#!/usr/bin/env python3
"""
firewall_probe.py — Day 5 / Week 1 closer
Reads iptables rules and demonstrates block/unblock via subprocess.
Run on the VICTIM VM: sudo python3 victim/firewall_probe.py
"""

import subprocess
import sys
import re
from datetime import datetime

def run(cmd):
    result = subprocess.run(cmd, capture_output=True, text=True)
    return result.returncode, result.stdout, result.stderr

def check_root():
    import os
    if os.geteuid() != 0:
        sys.exit("[ERROR] iptables needs root — run: sudo python3 firewall_probe.py")

def banner(title):
    print(f"\n{'-' * 60}")
    print(f"  {title}")
    print('-' * 60)

def show_rules():
    banner("Current iptables rules (iptables -L -n -v)")
    rc, out, err = run(["iptables", "-L", "-n", "-v", "--line-numbers"])
    if rc != 0:
        print(f"[ERROR] iptables failed: {err}")
        return
    print(out)

def count_blocks():
    banner("Block rules summary")
    rc, out, _ = run(["iptables", "-L", "INPUT", "-n", "--line-numbers"])
    if rc != 0:
        return
    drops = [l for l in out.splitlines() if re.search(r"DROP|REJECT", l)]
    accepts = [l for l in out.splitlines() if "ACCEPT" in l]
    print(f"  ACCEPT rules: {len(accepts)}")
    print(f"  DROP/REJECT : {len(drops)}")

TEST_IP = "10.0.2.99"

def demo_block_unblock():
    banner(f"Demo: block -> verify -> unblock ({TEST_IP})")
    rc, _, err = run(["iptables", "-I", "INPUT", "-s", TEST_IP, "-j", "DROP"])
    if rc != 0:
        print(f"[ERROR] Could not add rule: {err}")
        return
    print(f"  [+] Blocked {TEST_IP}")

    rc, out, _ = run(["iptables", "-L", "INPUT", "-n"])
    print(f"  [v] Rule visible: {TEST_IP in out}")

    rc, _, err = run(["iptables", "-D", "INPUT", "-s", TEST_IP, "-j", "DROP"])
    if rc != 0:
        print(f"[ERROR] Could not remove rule: {err}")
        return
    print(f"  [-] Unblocked {TEST_IP}")

    rc, out, _ = run(["iptables", "-L", "INPUT", "-n"])
    print(f"  [v] Rule removed: {TEST_IP not in out}")

def block_ip(ip):
    # exact rule check: the old substring test said 10.0.0.1 was blocked when 10.0.0.12 was (audit 2026-12-09)
    rc, _, _ = run(["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"])
    if rc == 0:
        print(f"  [=] {ip} already blocked")
        return True
    rc, _, err = run(["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"])
    if rc != 0:
        print(f"  [ERROR] block_ip({ip}) failed: {err}")
        return False
    print(f"  [+] Blocked {ip}")
    return True

def unblock_ip(ip):
    rc, _, err = run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"])
    if rc != 0:
        print(f"  [ERROR] unblock_ip({ip}) failed: {err}")
        return False
    print(f"  [-] Unblocked {ip}")
    return True

def main():
    print("=" * 60)
    print("  SentinelAI - firewall_probe.py")
    print(f"  {datetime.now():%Y-%m-%d %H:%M:%S}")
    print("=" * 60)

    check_root()
    show_rules()
    count_blocks()
    demo_block_unblock()

    print("\n[firewall_probe] Done.")
    print("Next: Week 3 will call block_ip(attacker_ip) from log_watcher.py")

if __name__ == "__main__":
    main()
