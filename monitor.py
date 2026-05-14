import requests, time, os

while True:
    try:
        d = requests.get('http://localhost:5000/api/trust', timeout=5).json()
        arp = next(s for s in d['signals'] if s['name'] == 'ARP Anomaly')
        os.system('cls')
        print(f"  Score:   {d['score']}/100")
        print(f"  Verdict: {d['verdict'].upper()}")
        print(f"  ARP:     {arp['status'].upper()} — {arp['detail']}")
        print(f"  Time:    {d['timestamp']}")
        print("\n  (Ctrl+C to stop)")
    except Exception as e:
        print(f"  Error: {e}")
    time.sleep(5)
