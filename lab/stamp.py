"""Adds the exact time to each line of the login log."""
import sys, time
with open("/var/log/auth.log", "a", buffering=1) as f:
    for line in sys.stdin: f.write(f"{time.time():.3f} {line}")
