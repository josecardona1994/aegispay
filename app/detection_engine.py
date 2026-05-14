"""
AegisPay - Detection Engine
Aggregates individual threat signals into a single Network Trust Score (0-100)
and translates that score into an enforcement decision for FinTech operations.

This is invoked:
  - On every page load (background polling)
  - Before every transaction (synchronous, blocking)
  - On every login attempt (synchronous, blocking)
"""
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional
import json
import os

from threat_signals import (
    ThreatSignal,
    detect_arp_anomaly,
    detect_dns_spoofing,
    verify_tls_pin,
    detect_evil_twin,
    signal_to_dict,
    start_passive_arp_sniffer,
)
from config import Config


@dataclass
class TrustAssessment:
    score: int                          # 0-100 aggregate
    verdict: str                        # "trusted", "caution", "blocked"
    signals: List[dict] = field(default_factory=list)
    timestamp: str = ""
    advice: str = ""

    def to_dict(self):
        return {
            "score": self.score,
            "verdict": self.verdict,
            "signals": self.signals,
            "timestamp": self.timestamp,
            "advice": self.advice,
        }


# ---------------------------------------------------------------------------
# Baseline persistence
# ---------------------------------------------------------------------------
BASELINE_FILE = 'aegispay_baseline.json'


def _load_baseline() -> dict:
    if not os.path.exists(BASELINE_FILE):
        return {}
    try:
        with open(BASELINE_FILE) as f:
            return json.load(f)
    except Exception:
        return {}


def _save_baseline(data: dict):
    try:
        with open(BASELINE_FILE, 'w') as f:
            json.dump(data, f, indent=2)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------
def assess_trust() -> TrustAssessment:
    """
    Run all detectors and return an aggregated TrustAssessment.

    If PROTECTION_MODE is 'off' (vulnerable v1), this still runs but the
    app code ignores the result -> demonstrates the attack succeeding.
    """
    baseline = _load_baseline()

    # Migrate old baseline format (gateway_mac only → full arp_table)
    if 'gateway_mac' in baseline and 'arp_table' not in baseline:
        baseline = {}
        _save_baseline(baseline)

    sig_arp = detect_arp_anomaly(baseline.get('arp_table'))
    sig_dns = detect_dns_spoofing(Config.CRITICAL_DOMAINS)
    sig_tls = verify_tls_pin('127.0.0.1', 5000, baseline.get('tls_pin'))
    sig_net = detect_evil_twin(Config.TRUSTED_NETWORKS_FILE)

    # On first run with no baseline, capture clean state
    if 'arp_table' not in baseline and sig_arp.evidence.get('baseline_table'):
        baseline['arp_table'] = sig_arp.evidence['baseline_table']
        _save_baseline(baseline)

    signals = [sig_arp, sig_dns, sig_tls, sig_net]

    # Weighted aggregation: critical signals dominate
    score = _aggregate_score(signals)
    verdict, advice = _decide(score, signals)

    return TrustAssessment(
        score=score,
        verdict=verdict,
        signals=[signal_to_dict(s) for s in signals],
        timestamp=datetime.utcnow().isoformat() + 'Z',
        advice=advice,
    )


def _aggregate_score(signals: List[ThreatSignal]) -> int:
    """
    Weighted average where critical signals pull the whole score down hard.
    A single critical signal caps the total at 25.
    Two critical signals cap the total at 10.
    """
    if not signals:
        return 50

    critical_count = sum(1 for s in signals if s.status == 'critical')
    if critical_count >= 2:
        return min(10, sum(s.score for s in signals) // len(signals))
    if critical_count == 1:
        return min(25, sum(s.score for s in signals) // len(signals))

    warning_count = sum(1 for s in signals if s.status == 'warning')
    base = sum(s.score for s in signals) // len(signals)
    if warning_count >= 2:
        return min(base, 65)
    return base


def _decide(score: int, signals: List[ThreatSignal]) -> tuple:
    if score < Config.TRUST_SCORE_BLOCK:
        critical = [s for s in signals if s.status == 'critical']
        names = ', '.join(s.name for s in critical) if critical else "multiple anomalies"
        return ("blocked",
                f"Transactions blocked. Detected: {names}. "
                f"Disconnect from this network and switch to mobile data.")

    if score < Config.TRUST_SCORE_WARN:
        warns = [s for s in signals if s.status in ('warning', 'critical')]
        names = ', '.join(s.name for s in warns) if warns else "elevated risk"
        return ("caution",
                f"Network risk elevated ({names}). "
                f"Step-up authentication required for transactions over $200.")

    return ("trusted", "Network environment looks clean.")


# ---------------------------------------------------------------------------
# Helpers used by Flask routes
# ---------------------------------------------------------------------------
def can_authorize_transaction(amount: float) -> tuple:
    """
    Returns (allowed: bool, reason: str, assessment: TrustAssessment).

    In v1 (vulnerable), this is bypassed entirely - the route just calls
    db.commit() without ever consulting the engine.
    """
    assessment = assess_trust()

    if not Config.is_protected():
        # v1: log only, never block
        return (True, "Protection mode disabled", assessment)

    if assessment.verdict == 'blocked':
        return (False, assessment.advice, assessment)

    if assessment.verdict == 'caution' and amount > 200:
        return (False,
                f"Step-up auth required for ${amount:.2f} on a cautious network",
                assessment)

    return (True, "Authorized", assessment)


def can_authorize_login() -> tuple:
    """Login is blocked only when network is fully untrusted (score < BLOCK)."""
    assessment = assess_trust()
    if not Config.is_protected():
        return (True, "Protection mode disabled", assessment)
    if assessment.verdict == 'blocked':
        return (False, assessment.advice, assessment)
    return (True, "Authorized", assessment)
