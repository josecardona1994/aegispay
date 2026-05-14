"""
AegisPay - Detection Test Script
Simulates an ARP spoof by temporarily corrupting the baseline,
then verifies the engine fires CRITICAL and blocks transactions.
"""
import json, requests, time, sys

BASELINE_FILE = 'aegispay_baseline.json'
API_URL = 'http://localhost:5000/api/trust'
FAKE_MAC = 'aa:bb:cc:dd:ee:ff'

def load_baseline():
    with open(BASELINE_FILE) as f:
        return json.load(f)

def save_baseline(data):
    with open(BASELINE_FILE, 'w') as f:
        json.dump(data, f, indent=2)

def call_trust():
    r = requests.get(API_URL, timeout=10)
    return r.json()

def main():
    # ---- Step 1: confirm clean state ----
    print("\n[1] Checking current trust state...")
    data = call_trust()
    print(f"    Score: {data['score']}  Verdict: {data['verdict']}")
    if data['verdict'] != 'trusted':
        print("    WARNING: Not starting from a trusted state. Reset baseline first.")
        print("    Run: curl -X POST http://localhost:5000/api/reset-baseline")
        sys.exit(1)

    # ---- Step 2: read baseline and pick a target IP ----
    baseline = load_baseline()
    arp_table = baseline.get('arp_table', {})
    if not arp_table:
        print("    ERROR: Baseline has no ARP entries. Reset baseline and try again.")
        sys.exit(1)

    # Use the phone IP (192.168.137.25) if present, otherwise first entry
    target_ip = '192.168.137.25' if '192.168.137.25' in arp_table else list(arp_table.keys())[0]
    real_mac = arp_table[target_ip]
    print(f"\n[2] Target IP: {target_ip}  Real MAC: {real_mac}")

    # ---- Step 3: inject fake MAC into baseline ----
    # This simulates: baseline captured real_mac, but ARP table now shows real_mac
    # and baseline shows fake_mac — same discrepancy as a real attack
    print(f"\n[3] Injecting attacker MAC into baseline: {FAKE_MAC}")
    arp_table[target_ip] = FAKE_MAC
    save_baseline(baseline)

    # ---- Step 4: call the API — should fire CRITICAL ----
    print("\n[4] Calling /api/trust — expecting BLOCKED...")
    time.sleep(0.5)
    data = call_trust()

    print(f"\n    Score:   {data['score']}")
    print(f"    Verdict: {data['verdict']}")

    arp_signal = next((s for s in data['signals'] if s['name'] == 'ARP Anomaly'), None)
    if arp_signal:
        print(f"    ARP:     {arp_signal['status'].upper()} — {arp_signal['detail']}")

    if data['verdict'] == 'blocked' and arp_signal and arp_signal['status'] == 'critical':
        print("\n  ✓  DETECTION WORKS — ARP spoof caught, transactions blocked.")
        result = "PASS"
    else:
        print("\n  ✗  Detection did NOT fire as expected.")
        result = "FAIL"

    # ---- Step 5: restore baseline ----
    print(f"\n[5] Restoring real MAC: {real_mac}")
    arp_table[target_ip] = real_mac
    save_baseline(baseline)

    # ---- Step 6: confirm recovery ----
    time.sleep(0.5)
    data = call_trust()
    print(f"\n[6] Recovery check — Score: {data['score']}  Verdict: {data['verdict']}")
    if data['verdict'] == 'trusted':
        print("    ✓  System returned to trusted state.")
    else:
        print("    ✗  Still not trusted — check signals above.")

    print(f"\n{'='*40}")
    print(f"  RESULT: {result}")
    print(f"{'='*40}\n")

if __name__ == '__main__':
    main()
