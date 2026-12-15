#!/usr/bin/env python3
"""Measure achievable request rate against the health-check GET gate (LAN upper bound).
The mu-plugin evaluates ?health-check-disable-plugin-hash= on EVERY front-end request
with a plain !== compare and NO rate limiting. We send wrong guesses and measure req/s.
"""
import sys, time, threading, urllib.request

URL = "http://localhost:8080/?health-check-disable-plugin-hash=00000000000000000000000000000000"
DURATION = float(sys.argv[1]) if len(sys.argv) > 1 else 5.0
THREADS = int(sys.argv[2]) if len(sys.argv) > 2 else 20

stop = False
counts = [0] * THREADS

def worker(idx):
    opener = urllib.request.build_opener()
    while not stop:
        try:
            with opener.open(URL, timeout=10) as r:
                r.read(64)
            counts[idx] += 1
        except Exception:
            counts[idx] += 1  # a rejected/failed request still consumed a guess attempt

t0 = time.time()
threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(THREADS)]
for t in threads: t.start()
time.sleep(DURATION)
stop = True
time.sleep(0.5)
elapsed = time.time() - t0
total = sum(counts)
rate = total / elapsed
print(f"threads={THREADS} duration={elapsed:.2f}s requests={total} rate={rate:.1f} req/s")
ks = 2**31
print(f"keyspace=2^31={ks}")
print(f"blind online worst-case @ this rate: {ks/rate:.0f} s = {ks/rate/3600:.1f} h = {ks/rate/86400:.2f} days")
print(f"blind online average   @ this rate: {ks/rate/2:.0f} s = {ks/rate/2/3600:.1f} h")
