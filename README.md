# AegisPay

**A mobile FinTech application with adaptive multi-signal network defence.**

IT5010 — Wireless, Mobile, and IoT Security · Assessment 3 (2026)

---

## What's in this repository

```
aegispay/
├── app/                       Flask backend + detection engine
│   ├── app.py                 Main Flask application (entry point)
│   ├── config.py              Vulnerable/protected mode toggle
│   ├── models.py              SQLite models (users, tx, alerts)
│   ├── detection_engine.py    Trust Score aggregator
│   └── threat_signals.py      Four independent threat detectors
│
├── templates/                 Jinja2 HTML templates (cyberpunk theme)
├── static/                    CSS, JS, PWA manifest, icons
│
├── attack_lab/                Scripts to run on Kali VM
│   ├── arp_spoof.sh           Bettercap-based ARP+DNS attack
│   ├── dns_spoof.py           Pure Scapy DNS spoofer
│   ├── evil_twin.sh           Evil Twin AP (needs AR9271 adapter)
│   └── README_ATTACK.md       Attack vectors & cheatsheet
│
├── docs/                      Deliverables & supporting material
│   ├── AegisPay_Report.docx   Written report (1,527 words)
│   ├── AegisPay_Demo.pptx     9-slide presentation deck
│   ├── architecture.png       System architecture diagram
│   ├── demo_script.md         Minute-by-minute demo script
│   └── screenshot_*.png       PWA screenshots for the report
│
├── requirements.txt           Python dependencies
├── INSTALL_WINDOWS.md         Setup guide for the host machine
└── README.md                  This file
```

## Quick start

1. Read `INSTALL_WINDOWS.md` for the host setup.
2. Read `attack_lab/README_ATTACK.md` for the Kali VM setup.
3. Read `docs/demo_script.md` for the live demonstration walkthrough.
4. The report at `docs/AegisPay_Report.docx` is ready for submission.

## Key technical decisions

| Concern              | Choice                       | Why                                       |
| -------------------- | ---------------------------- | ----------------------------------------- |
| Mobile platform      | Progressive Web App (PWA)    | Cross-OS, single codebase, installable    |
| Backend              | Python Flask                 | Familiar territory, fast iteration        |
| Detection language   | Python (Scapy, dnspython)    | Same stack, low context switch            |
| DNS ground-truth     | Cloudflare DoH (1.1.1.1)     | Encrypted, attacker-resistant             |
| Aggregation          | Non-linear (critical-capped) | Single decisive signal cannot be diluted  |
| Demo strategy        | v1 vs v2 toggle              | Same codebase, attack visible both modes  |

## Mapping to subject learning outcomes

- **SLO2** (analyse threats): four detectors, each tied to MITRE
  ATT&CK / OWASP MASVS taxonomies (see Appendix D of the report).
- **SLO3** (implement solutions): working prototype with live
  attack/defence demonstration.
- **SLO4** (design enterprise solutions): architecture, business model,
  and Scams Prevention Framework alignment.

## Demo credentials (intentionally trivial)

- Username: `maria.santos`
- Password: `Demo2026!`

These are seeded into the SQLite database on first run and pre-filled in
the login form for assessor convenience.

## Author

Solo submission, single-member group as approved by the academic teacher
(per assessment specification, Group Formation section).
