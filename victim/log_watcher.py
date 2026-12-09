#!/usr/bin/env python3
"""
log_watcher.py — Week 2 foundation
Follows /var/log/auth.log live and prints new lines as they arrive.
Run on the VICTIM VM: sudo python3 victim/log_watcher.py
"""

import time
import sys
import os
import re
from datetime import datetime

LOG_FILE = "/var/log/auth.log"
POLL_SEC = 0.5

PATTERNS = {
    "BRUTE-FORCE":  re.compile(r"Failed password", re.IGNORECASE),
    "INVALID USER": re.compile(r"Invalid user", re.IGNORECASE),
    "AUTH FAIL":    re.compile(r"authentication failure", re.IGNORECASE),
    "LOGIN OK":     re.compile(r"Accepted (password|publickey)", re.IGNORECASE),
    "ROOT ATTEMPT": re.compile(r"(user root|ROOT)", re.IGNORECASE),
}

def classify(line: str) -> str:
    for label, pattern in PATTERNS.items():
        if pattern.search(line):
            return label
    return "INFO"

def tail_file(path: str):
    try:
        f = open(path, "r", encoding="utf-8", errors="replace")   # one bad byte in auth.log killed the watcher
    except PermissionError:
        sys.exit(f"[ERROR] Cannot read {path} — try: sudo python3 log_watcher.py")
    except FileNotFoundError:
        sys.exit(f"[ERROR] Log file not found: {path}")

    f.seek(0, os.SEEK_END)
    print(f"[{datetime.now():%H:%M:%S}] Watching {path} — waiting for events...\n")

    try:
        while True:
            line = f.readline()
            if line:
                yield line.rstrip()
            else:
                time.sleep(POLL_SEC)
    finally:
        f.close()

def main():
    print("=" * 60)
    print("  SentinelAI - log_watcher.py (Week 2 seed)")
    print("  Press Ctrl-C to stop.")
    print("=" * 60)

    for line in tail_file(LOG_FILE):
        tag = classify(line)
        ts = datetime.now().strftime("%H:%M:%S")
        print(f"[{ts}] {tag}")
        print(f"       {line}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[log_watcher] Stopped.")
