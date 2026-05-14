# AegisPay - Windows Installation Guide

Complete setup in ~10 minutes on a fresh Windows machine.

## Prerequisites

- **Python 3.10+** — verify with `python --version` in PowerShell.
  If missing, install from https://www.python.org (check "Add to PATH").
- **A web browser** (Chrome / Edge recommended for PWA install)
- Optional: **VirtualBox or VMware** for running the Kali attack VM

---

## Step 1: Extract the project

Unzip `aegispay.zip` somewhere convenient, e.g. `C:\Users\You\aegispay\`.

```
aegispay\
├── app\
├── templates\
├── static\
├── attack_lab\
├── docs\
└── requirements.txt
```

---

## Step 2: Create a virtual environment

Open PowerShell in the project root:

```powershell
cd C:\Users\You\aegispay
python -m venv venv
.\venv\Scripts\Activate.ps1
```

(If activation is blocked, run as admin once:
`Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`)

---

## Step 3: Install dependencies

```powershell
pip install -r requirements.txt
```

This installs Flask, Flask-Login, Flask-SQLAlchemy, Scapy, dnspython,
cryptography, and requests.

---

## Step 4: Run AegisPay v2 (PROTECTED, demo default)

```powershell
$env:PROTECTION_MODE = "on"
python app\app.py
```

You should see:

```
============================================================
  AegisPay v2.0 (PROTECTED)
  Protection Mode: ON
  Listening on http://0.0.0.0:5000
  Demo user: maria.santos / Demo2026!
============================================================
```

Open `http://localhost:5000` in your browser.

---

## Step 5: Run from your phone (the actual demo)

1. Make sure your **phone and laptop are on the same WiFi**.
2. Find your laptop's IP:
   ```powershell
   ipconfig | findstr IPv4
   ```
   Note the address (e.g. `192.168.1.42`).
3. On your phone browser, go to `http://192.168.1.42:5000`
4. **Install as PWA**: Chrome menu → "Install app". The AegisPay icon
   now appears on your home screen — opens fullscreen, no browser bars.

---

## Step 6: Toggle to v1 (VULNERABLE) for the demo's "before" half

Stop the server (Ctrl+C), then:

```powershell
$env:PROTECTION_MODE = "off"
python app\app.py
```

The footer turns red, the version badge reads `v1.0`. The detection
engine still runs in the background but the routes never consult it,
so transactions go through regardless of network state.

---

## Demo Workflow (full sequence)

| Phase | Command | What audience sees |
|-------|---------|---------------------|
| 1. Setup vulnerable | `$env:PROTECTION_MODE="off"; python app\app.py` | Red footer "MODE: OFF" |
| 2. Show normal use | (on phone) login + transfer | Everything works fine |
| 3. Launch attack | (on Kali VM) `sudo ./arp_spoof.sh <phone_ip>` | Attack starts silently |
| 4. Demonstrate breach | (on phone) repeat login + transfer | Transfers still complete (!), creds visible in Kali |
| 5. Switch to protected | Stop server, `$env:PROTECTION_MODE="on"; python app\app.py` | Green footer "MODE: ON" |
| 6. Show defence | (on phone) reload | Trust Score drops to red, transfer blocked |

---

## Troubleshooting

**"Connection refused" on phone**
- Windows Firewall is blocking port 5000. Allow it:
  ```powershell
  New-NetFirewallRule -DisplayName "AegisPay" -Direction Inbound `
    -LocalPort 5000 -Protocol TCP -Action Allow
  ```

**Trust Score stuck on "scanning..."**
- The `/api/trust` endpoint failed. Check the Flask console for errors.
- DoH timeout: test internet works on the laptop.

**ARP detection doesn't fire on Windows**
- Run AegisPay as Administrator. Some `arp -a` queries need elevation.
- Confirm the baseline file `aegispay_baseline.json` was created (first run).

**PWA "Install app" option missing**
- Make sure you're on Chrome / Edge / Brave.
- The page must be served on `localhost` or HTTPS — both qualify.
- Reload twice; sometimes the manifest takes a beat.
