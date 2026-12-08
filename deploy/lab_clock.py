#!/usr/bin/env python3
"""
lab_clock.py — set the lab clocks from the desktop (Block 8, found in the cold-start check).

    python deploy/lab_clock.py

After a pause or snapshot restore the victim's clock can be hours off (2026-12-09: -11438 s) and
`chronyc makestep` did not fix it: chrony reached its internet servers but marked them all unusable ('^?' in
`chronyc sources`), so it had nothing to step to. This measures the victim's skew against the desktop the way lab_check does (midpoint of the ssh
round trip), steps the victim by that skew relative to its own clock (so ssh login time does not matter), then
restarts Kali's timesyncd, which syncs from the victim.
"""

import subprocess
import sys
import time

VICTIM = "kali@192.168.56.10"
KALI = "kali@192.168.56.20"
TOLERANCE = 0.3       # seconds; smaller skews are left alone
SSH = ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes"]


def step_cmd(skew):
    """Remote command that moves the victim's clock by -skew seconds, measured on the victim itself."""
    return ("sudo -n python3 -c \"import subprocess, time; subprocess.run(['date', '-u', '-s', "
            f"'@%.3f' % (time.time() - {skew:.3f})], check=True, stdout=subprocess.DEVNULL)\"")


def measure(run, clock):
    t0 = clock()
    p = run([*SSH, VICTIM, "date +%s.%N"], capture_output=True, text=True, timeout=30)
    t1 = clock()
    return float(p.stdout.strip()) - (t0 + t1) / 2


def main(argv=None, run=subprocess.run, clock=time.time, sleep=time.sleep):
    skew = measure(run, clock)
    print(f"victim skew {skew:+.2f} s")
    if abs(skew) > TOLERANCE:
        run([*SSH, VICTIM, step_cmd(skew)], capture_output=True, text=True, timeout=30)
        skew = measure(run, clock)
        print(f"victim stepped, skew now {skew:+.2f} s")
    run([*SSH, KALI, "sudo -n systemctl restart systemd-timesyncd"], capture_output=True, text=True, timeout=30)
    sleep(5)
    print("kali timesyncd restarted (syncs from the victim); check: bash deploy/lab-check.sh")
    return 0 if abs(skew) <= 1.0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
