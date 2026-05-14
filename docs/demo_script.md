# AegisPay — Demo Script

A minute-by-minute, sentence-by-sentence guide for the 5-minute live
demonstration in Week 10. **Practice this end-to-end at least three times
before the real run.**

---

## Pre-demo checklist (15 min before class)

- [ ] Phone fully charged, screen brightness at 100%, battery saver OFF
- [ ] Phone connected to the demo Wi-Fi (your hotspot or class Wi-Fi)
- [ ] Laptop on the same network, IP confirmed via `ipconfig`
- [ ] Windows Firewall rule for port 5000 already added
- [ ] Two PowerShell windows open and ready:
  - Window A: `cd C:\...\aegispay; .\venv\Scripts\Activate.ps1` (idle)
  - Window B: `cd C:\...\aegispay; .\venv\Scripts\Activate.ps1` (idle)
- [ ] Kali VM booted, sudo password fresh, terminal large font, `arp_spoof.sh` ready
- [ ] AegisPay PWA installed on phone home screen
- [ ] Trusted_networks.json contains your demo network (for clean baseline)
- [ ] Browser console open on phone for visible Trust Score updates
- [ ] Slide deck open in Presenter mode on a second screen
- [ ] Backup video recording on USB stick (in case live demo fails)

---

## SLIDE 1 — Title (0:00 - 0:15)

**Say:** "Good morning. I'm presenting AegisPay — a mobile FinTech
application with adaptive multi-signal network defence. In the next
five minutes I'll show you a real attack, and a working defence."

*Click to next.*

---

## SLIDE 2 — The Threat (0:15 - 0:50)

**Say (point at the numbers):** "In 2025, Australians lost 2.18 billion
dollars to scams — up 7.8 percent year on year, with over 65,000
phishing reports. Mobile is the primary attack surface. Today I'll
demonstrate one of the most underestimated attack classes against mobile
banking — and the defence I built for it."

*Click to next.*

---

## SLIDE 3 — The Gap (0:50 - 1:20)

**Say:** "Current banking apps treat HTTPS as the security boundary.
That's the bug. The moment a user opens their wallet on a hostile Wi-Fi,
HTTPS alone is not enough. AegisPay continuously verifies the network
itself — four detectors, evaluated every five seconds, surfaced to the
user as a single Trust Score."

*Click to next.*

---

## SLIDE 4 — Architecture (1:20 - 1:50)

**Say (gesture at diagram):** "The mobile device runs a Progressive Web
App. Inside the app, a Trust Engine consumes four detectors — ARP, DNS,
TLS pinning, and network profile — and emits one of three verdicts:
allow, step-up, or block. Cloudflare's DNS-over-HTTPS provides
ground-truth resolution that an on-network attacker cannot tamper with."

*Click to next. **PIVOT TO LIVE DEMO.***

---

## SLIDE 5 — Demo: BEFORE (1:50 - 3:00)

**Switch to phone screen mirror.**

**Say:** "Let me show you the attack. Here's AegisPay v1 running in
vulnerable mode."

*On laptop Window A — should already be running:* `python app/app.py` with
`PROTECTION_MODE=off`. Footer shows red "MODE: OFF".

**Say:** "I'll log in as Maria Santos." *(Tap Authenticate.)*

**Say:** "Now, on my Kali VM, I'll launch a real ARP and DNS spoofing
attack against my own phone."

*Switch to Kali terminal:* `sudo ./arp_spoof.sh <phone_ip> wlan0`

*Wait 5 seconds.*

**Say:** "The attack is now live. Notice — the app gives no warning. I
can complete a transfer like normal."

*On phone:* Tap Transfer → Recipient "John Smith" → BSB → Amount $500 →
Authorize Transfer. **Transfer completes.**

**Say (point at Kali terminal):** "And here, on the attacker's screen, you
can see the credentials and transaction details captured in plain text.
The user has no idea anything went wrong."

*Click to next slide.*

---

## SLIDE 6 — Demo: AFTER (3:00 - 4:00)

**Say:** "Now let's switch on the defence — without stopping the attack."

*Window A: Ctrl+C to stop the server.*
*Window A: `$env:PROTECTION_MODE="on"; python app/app.py`*

**Footer turns green: "MODE: ON" / version v2.0.**

**Say:** "Same code, same network, same active attack. But now —"

*On phone:* Pull-to-refresh. **Trust widget transitions: green → red within 5 seconds.**

**Say:** "Within five seconds the engine has caught two critical signals.
ARP — the gateway MAC drifted, so someone is poisoning the cache. DNS —
the local resolver disagrees with Cloudflare DoH, which means DNS spoofing.
Aggregate score drops to 8 out of 100."

*On phone:* Tap Transfer → fill same details → tap Authorize.

**The BLOCKED screen appears.**

**Say:** "Same five-hundred-dollar transfer. Refused. Logged. The user is
told exactly what is wrong and what to do — disconnect from this network,
switch to mobile data, retry."

*Click to next.*

---

## SLIDE 7 — Detectors (4:00 - 4:25)

**Say:** "Each detector targets a specific attack class mapped to MITRE
ATT&CK or OWASP MASVS. Critically, they are heterogeneous — an attacker
must defeat all four simultaneously, which raises the cost of a successful
attack from negligible to substantial."

*Click to next.*

---

## SLIDE 8 — Business Impact (4:25 - 4:50)

**Say:** "AegisPay aligns directly with Australia's new Scams Prevention
Framework, which became law in 2025. The commercial model is a free
consumer wallet plus a per-MAU SDK licensed to FinTechs at AUD 0.18 —
materially below the marginal fraud loss per user. Every blocked event
produces a forensic record that turns angry support calls into
evidence-based conversations."

*Click to next.*

---

## SLIDE 9 — Q&A (4:50 - 5:00)

**Say:** "AegisPay turns implicit trust into observable, auditable
verification. Happy to take questions."

---

## Q&A — Likely Questions and Strong Answers

**Q: Why didn't you just use a VPN?**
A: A VPN protects traffic in transit but does nothing about a hostile
endpoint or a compromised root certificate. AegisPay's TLS pinning
detector catches forged certificates regardless of the transport. They're
complementary, not equivalent.

**Q: What about false positives on legitimate networks?**
A: Two safeguards. First, the network-profile detector returns "warning"
not "critical" on unrecognised networks, so users aren't blocked the
moment they roam. Second, only critical signals from independent
detectors compound to trigger a hard block — at least two have to fire,
which is statistically rare outside an actual attack.

**Q: Could an attacker bypass DoH detection?**
A: Only by also intercepting HTTPS to cloudflare-dns.com, which would
require a forged cert — and TLS pinning catches that. Defeating both
simultaneously requires compromising the device itself, at which point
mobile-app security alone cannot help.

**Q: How would this scale to a real bank with 5 million users?**
A: The detection runs entirely on-device — zero backend cost. The only
backend touch points are the existing API for transactions and an alert
log endpoint, both of which are trivially horizontally scalable. Cost
scales with telemetry volume, not user count.

**Q: Why a PWA and not a native app?**
A: Three reasons. First, single codebase across iOS and Android cuts
build complexity. Second, install-to-home-screen plus full-screen mode
means the user experience is indistinguishable from native. Third — and
most importantly for a security demonstration — the PWA stack is
auditable end to end without dealing with platform sandboxes that hide
the network behaviour I want to show.

**Q: What about a sophisticated attacker who knows AegisPay is running?**
A: They would still need to defeat four heterogeneous detectors at once —
forge ARP, forge DNS in a way DoH agrees with, forge a cert that matches
the pinned fingerprint, and replicate the trusted BSSID on the same
channel. The cost of mounting that attack against a single user is now
high enough to make the user uneconomic as a target.

**Q: Did you build this alone?**
A: Yes — the academic teacher approved a single-member group as per the
assessment specification's group-formation clause. The Table of
Contributions in Appendix A reflects this.
