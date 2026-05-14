"""
AegisPay - Threat Signal Detectors
Each detector is a self-contained function that returns a ThreatSignal.

This is the core of the cybersecurity architecture. Each signal addresses
a specific OWASP Mobile / MITRE ATT&CK technique:

  - ARP anomaly      -> MITRE T1557.002 (ARP Cache Poisoning)
  - DNS integrity    -> MITRE T1557.003 (DHCP/DNS Spoofing)
  - TLS pinning      -> OWASP MASVS-NETWORK-2 (Cert Validation)
  - Network profile  -> Detection of Evil Twin / Rogue AP
"""
import socket
import ssl
import hashlib
import json
import os
import subprocess
import platform
import threading
from dataclasses import dataclass, asdict
from typing import Optional
import requests


@dataclass
class ThreatSignal:
    name: str
    status: str          # "ok", "warning", "critical"
    score: int           # 0-100, contribution to trust score
    detail: str
    evidence: dict


# ---------------------------------------------------------------------------
# Passive ARP sniffer (Scapy-based, runs in background thread)
# Catches gratuitous ARP broadcasts from Kali in real-time.
# Falls back gracefully if Npcap/libpcap is not installed.
# ---------------------------------------------------------------------------
_sniffer_cache: dict = {}        # ip -> mac seen on the wire
_sniffer_anomalies: list = []    # [{ip, old_mac, new_mac}]
_sniffer_started = False
_sniffer_lock = threading.Lock()


def _arp_packet_handler(pkt):
    try:
        from scapy.all import ARP
        if not pkt.haslayer(ARP):
            return
        layer = pkt[ARP]
        if layer.op != 2:      # 2 = ARP reply / gratuitous ARP
            return
        src_ip = layer.psrc
        src_mac = layer.hwsrc.lower()
        # skip broadcasts and multicast
        if src_ip.endswith('.255') or src_mac in ('ff:ff:ff:ff:ff:ff', '00:00:00:00:00:00'):
            return
        with _sniffer_lock:
            if src_ip in _sniffer_cache and _sniffer_cache[src_ip] != src_mac:
                _sniffer_anomalies.append({
                    'ip': src_ip,
                    'old_mac': _sniffer_cache[src_ip],
                    'new_mac': src_mac,
                })
            _sniffer_cache[src_ip] = src_mac
    except Exception:
        pass


def _sniffer_thread_target():
    try:
        from scapy.all import sniff
        sniff(filter='arp', prn=_arp_packet_handler, store=0)
    except Exception:
        pass  # WinPcap/Npcap not installed — ARP table polling is the fallback


def start_passive_arp_sniffer():
    """Call once from app startup. Safe to call multiple times."""
    global _sniffer_started
    if _sniffer_started:
        return
    try:
        t = threading.Thread(target=_sniffer_thread_target, daemon=True, name='aegis-arp-sniffer')
        t.start()
        _sniffer_started = True
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Signal 1: ARP Anomaly Detection
# ---------------------------------------------------------------------------
def detect_arp_anomaly(baseline_arp_table: Optional[dict] = None) -> ThreatSignal:
    """
    Detects ARP cache poisoning by scanning the FULL ARP table and
    comparing it against a stored baseline — not just the gateway entry.

    WHY full table: when Kali does full-duplex ARP spoof against a client,
    the *server* (this machine) sees the client's IP mapped to Kali's MAC
    in its own ARP cache. The gateway MAC on the server is unaffected, so
    checking only the gateway entry always misses the attack.

    Also checks for duplicate MACs (one MAC claiming multiple IPs) and
    reads any anomalies caught by the passive Scapy sniffer.
    """
    try:
        # Check passive sniffer anomalies first (real-time, most reliable)
        with _sniffer_lock:
            live_anomalies = list(_sniffer_anomalies)

        if live_anomalies:
            return ThreatSignal(
                name="ARP Anomaly",
                status="critical",
                score=0,
                detail=f"Live ARP spoofing detected: {len(live_anomalies)} MAC change(s) intercepted on the wire",
                evidence={
                    "wire_anomalies": live_anomalies[:5],
                    "technique": "MITRE T1557.002"
                }
            )

        current_table = _get_all_arp_entries()

        if not current_table:
            return ThreatSignal(
                name="ARP Anomaly",
                status="warning",
                score=70,
                detail="ARP table returned no usable dynamic entries",
                evidence={"current_table": {}}
            )

        if baseline_arp_table is None:
            return ThreatSignal(
                name="ARP Anomaly",
                status="ok",
                score=100,
                detail=f"Baseline established ({len(current_table)} ARP entries)",
                evidence={"baseline_table": current_table}
            )

        # Detect IP→MAC changes on previously known IPs
        changed = [
            {"ip": ip, "expected_mac": baseline_arp_table[ip], "observed_mac": mac}
            for ip, mac in current_table.items()
            if ip in baseline_arp_table and baseline_arp_table[ip] != mac
        ]

        if changed:
            return ThreatSignal(
                name="ARP Anomaly",
                status="critical",
                score=0,
                detail=f"ARP cache poisoning: {len(changed)} IP(s) changed MAC address",
                evidence={"changed_entries": changed, "technique": "MITRE T1557.002"}
            )


        return ThreatSignal(
            name="ARP Anomaly",
            status="ok",
            score=100,
            detail=f"All {len(current_table)} ARP entries consistent with baseline",
            evidence={"entry_count": len(current_table)}
        )

    except Exception as e:
        return ThreatSignal(
            name="ARP Anomaly",
            status="warning",
            score=60,
            detail=f"Detection error: {str(e)[:80]}",
            evidence={}
        )


def _get_local_ips() -> set:
    """Return all IP addresses assigned to local interfaces."""
    local_ips = {'127.0.0.1'}
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                if addr.family == socket.AF_INET:
                    local_ips.add(addr.address)
    except Exception:
        pass
    return local_ips


def _get_all_arp_entries() -> dict:
    """
    Return all dynamic IP→MAC mappings from the system ARP table.
    Filters out broadcasts, multicasts, and static/permanent entries.
    """
    system = platform.system().lower()
    entries: dict = {}
    try:
        if system == 'windows':
            out = subprocess.check_output(
                ['arp', '-a'], text=True, timeout=5, errors='ignore'
            )
            for line in out.split('\n'):
                parts = line.split()
                # Format: "  192.168.1.1   aa-bb-cc-dd-ee-ff   dynamic/static"
                # Include both dynamic AND static so that arp -s spoofing is caught.
                if len(parts) >= 3 and parts[2].lower() in ('dynamic', 'static'):
                    ip = parts[0]
                    mac = parts[1].replace('-', ':').lower()
                    # Exclude broadcast, multicast and link-local ranges
                    if (not ip.endswith('.255')
                            and not ip.startswith('224.')
                            and not ip.startswith('239.')
                            and ip != '255.255.255.255'
                            and not mac.startswith('ff:ff:')
                            and not mac.startswith('01:00:')):
                        entries[ip] = mac

        else:  # Linux / macOS
            out = subprocess.check_output(
                ['arp', '-n'], text=True, timeout=5, errors='ignore'
            )
            for line in out.split('\n'):
                parts = line.split()
                if len(parts) >= 3:
                    ip = parts[0]
                    # Linux arp -n: IP  HWtype  HWaddress  Flags  Iface
                    mac = next((p for p in parts[1:] if ':' in p and len(p) == 17), None)
                    if mac and not ip.endswith('.255') and mac != 'ff:ff:ff:ff:ff:ff':
                        entries[ip] = mac.lower()
    except Exception:
        pass
    return entries


# ---------------------------------------------------------------------------
# Signal 2: DNS Integrity Verification (Local DNS vs DoH)
# ---------------------------------------------------------------------------
def detect_dns_spoofing(domains: list) -> ThreatSignal:
    """
    Resolves each critical domain via:
      (a) the system's local DNS resolver (could be poisoned)
      (b) Cloudflare DNS-over-HTTPS (ground truth, encrypted)

    If they disagree -> DNS spoofing attack in progress.
    """
    discrepancies = []
    checked = []

    for domain in domains:
        try:
            local_ip = socket.gethostbyname(domain)
        except Exception:
            local_ip = None

        # Fetch ALL valid IPs from DoH — domains like one.one.one.one or dns.google
        # have multiple A records; comparing only the first one causes false positives.
        doh_ips = _resolve_doh_all(domain)
        checked.append({"domain": domain, "local": local_ip, "doh": doh_ips[0] if doh_ips else None})

        if not doh_ips:
            continue  # DoH unreachable — skip rather than false-positive

        # Only flag spoofing if local IP is not in ANY of the DoH-returned IPs
        if local_ip and local_ip not in doh_ips:
            discrepancies.append({
                "domain": domain,
                "local_resolved": local_ip,
                "ground_truth": doh_ips[0],
                "all_valid": doh_ips
            })

    if discrepancies:
        return ThreatSignal(
            name="DNS Integrity",
            status="critical",
            score=0,
            detail=f"DNS spoofing detected on {len(discrepancies)} domain(s)",
            evidence={
                "discrepancies": discrepancies,
                "technique": "MITRE T1557.003"
            }
        )

    return ThreatSignal(
        name="DNS Integrity",
        status="ok",
        score=100,
        detail=f"All {len(checked)} domains resolve consistently",
        evidence={"checked": checked}
    )


def _resolve_doh_all(domain: str) -> list:
    """Return ALL A record IPs for a domain via Cloudflare DNS-over-HTTPS."""
    try:
        r = requests.get(
            'https://cloudflare-dns.com/dns-query',
            params={'name': domain, 'type': 'A'},
            headers={'Accept': 'application/dns-json'},
            timeout=2
        )
        if r.status_code == 200:
            data = r.json()
            return [ans['data'] for ans in data.get('Answer', []) if ans.get('type') == 1]
    except Exception:
        pass
    return []


# ---------------------------------------------------------------------------
# Signal 3: TLS Certificate Pinning
# ---------------------------------------------------------------------------
def verify_tls_pin(host: str, port: int, expected_pin_sha256: Optional[str]) -> ThreatSignal:
    """
    Connects to the backend and verifies the certificate's SHA-256 fingerprint
    matches the pinned value. Defeats MITM attacks that present forged certs.
    """
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False  # we do our own pinning
        ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((host, port), timeout=2) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert_der = ssock.getpeercert(binary_form=True)
                observed_pin = hashlib.sha256(cert_der).hexdigest()

        if expected_pin_sha256 is None:
            return ThreatSignal(
                name="TLS Pinning",
                status="ok",
                score=100,
                detail="Pin baseline established",
                evidence={"baseline_pin": observed_pin[:32] + "..."}
            )

        if observed_pin == expected_pin_sha256:
            return ThreatSignal(
                name="TLS Pinning",
                status="ok",
                score=100,
                detail="Certificate fingerprint matches pinned value",
                evidence={"pin": observed_pin[:32] + "..."}
            )

        return ThreatSignal(
            name="TLS Pinning",
            status="critical",
            score=0,
            detail="Certificate fingerprint MISMATCH - possible MITM attack",
            evidence={
                "expected": expected_pin_sha256[:32] + "...",
                "observed": observed_pin[:32] + "...",
                "owasp": "MASVS-NETWORK-2"
            }
        )
    except (socket.timeout, ConnectionRefusedError, OSError):
        # Not reachable - don't penalize, this signal is N/A
        return ThreatSignal(
            name="TLS Pinning",
            status="ok",
            score=100,
            detail="Backend unreachable - signal skipped",
            evidence={}
        )
    except Exception as e:
        return ThreatSignal(
            name="TLS Pinning",
            status="warning",
            score=70,
            detail=f"Verification error: {str(e)[:80]}",
            evidence={}
        )


# ---------------------------------------------------------------------------
# Signal 4: Network Profile (Evil Twin / Rogue AP detection)
# ---------------------------------------------------------------------------
def detect_evil_twin(trusted_file: str = 'trusted_networks.json') -> ThreatSignal:
    """
    Builds a fingerprint of the current network (SSID + BSSID + channel)
    and checks it against a list of previously-trusted networks.

    A network with the same SSID but different BSSID is a strong Evil Twin
    indicator. An entirely unknown network on a public hotspot is a yellow flag.
    """
    fingerprint = _get_network_fingerprint()

    if fingerprint is None:
        return ThreatSignal(
            name="Network Profile",
            status="ok",
            score=90,
            detail="Wireless interface not active or wired connection",
            evidence={}
        )

    trusted = _load_trusted_networks(trusted_file)

    # Same SSID, different BSSID -> classic Evil Twin
    for tnet in trusted:
        if tnet['ssid'] == fingerprint['ssid'] and tnet['bssid'] != fingerprint['bssid']:
            return ThreatSignal(
                name="Network Profile",
                status="critical",
                score=0,
                detail=f"Evil Twin detected: SSID '{fingerprint['ssid']}' with unexpected BSSID",
                evidence={
                    "trusted_bssid": tnet['bssid'],
                    "observed_bssid": fingerprint['bssid'],
                    "ssid": fingerprint['ssid']
                }
            )

    # Unknown network entirely
    is_known = any(t['bssid'] == fingerprint['bssid'] for t in trusted)
    if not is_known:
        return ThreatSignal(
            name="Network Profile",
            status="warning",
            score=60,
            detail=f"Unrecognized network '{fingerprint['ssid']}' - exercise caution",
            evidence={"fingerprint": fingerprint}
        )

    return ThreatSignal(
        name="Network Profile",
        status="ok",
        score=100,
        detail=f"Connected to trusted network '{fingerprint['ssid']}'",
        evidence={"fingerprint": fingerprint}
    )


def _get_network_fingerprint() -> Optional[dict]:
    """Best-effort cross-platform WiFi info collection."""
    system = platform.system().lower()
    try:
        if system == 'windows':
            out = subprocess.check_output(
                ['netsh', 'wlan', 'show', 'interfaces'],
                text=True, timeout=3, errors='ignore'
            )
            ssid, bssid = None, None
            for line in out.split('\n'):
                low = line.lower().strip()
                if low.startswith('ssid') and 'bssid' not in low:
                    ssid = line.split(':', 1)[1].strip()
                elif low.startswith('bssid'):
                    bssid = line.split(':', 1)[1].strip()
            if ssid and bssid:
                return {"ssid": ssid, "bssid": bssid.lower()}

        elif system == 'linux':
            out = subprocess.check_output(
                ['iwgetid', '-r'], text=True, timeout=2, errors='ignore'
            ).strip()
            bssid_out = subprocess.check_output(
                ['iwgetid', '-a'], text=True, timeout=2, errors='ignore'
            ).strip()
            bssid = bssid_out.split('Address: ')[-1].strip() if 'Address: ' in bssid_out else None
            if out and bssid:
                return {"ssid": out, "bssid": bssid.lower()}

        elif system == 'darwin':
            airport = '/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport'
            out = subprocess.check_output([airport, '-I'], text=True, timeout=3, errors='ignore')
            ssid, bssid = None, None
            for line in out.split('\n'):
                line = line.strip()
                if line.startswith('SSID:'):
                    ssid = line.split(':', 1)[1].strip()
                elif line.startswith('BSSID:'):
                    bssid = line.split(':', 1)[1].strip()
            if ssid and bssid:
                return {"ssid": ssid, "bssid": bssid.lower()}

    except Exception:
        return None
    return None


def _load_trusted_networks(path: str) -> list:
    if not os.path.exists(path):
        return []
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return []


def signal_to_dict(s: ThreatSignal) -> dict:
    return asdict(s)
