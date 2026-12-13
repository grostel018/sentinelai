#!/usr/bin/env python3
"""
lab_clock.py — set the lab clocks from the desktop (Block 8, found in the cold-start check).

    python deploy/lab_clock.py

After a pause or snapshot restore the victim's clock can be hours off (2026-12-09: -11438 s) and
`chronyc makestep` did not fix it: chrony reached its internet servers but marked them all unusable ('^?' in
`chronyc sources`), so it had nothing to step to. This measures the victim's skew against the desktop on an open ssh connection (ssh_probe), steps the victim by that skew relative to its own clock (so ssh login time does not matter), then
restarts Kali's timesyncd, which syncs from the victim.

The desktop is the reference, so it is checked first (2026-12-13: a laptop was 5.6 s slow, the victim was stepped
to the wrong time and chrony pulled it back). With internet, a desktop more than 1 s off stops the run; without
internet the check is skipped. --force goes on anyway.
"""

import socket
import struct
import subprocess
import sys
import time

VICTIM = "kali@192.168.56.10"
KALI = "kali@192.168.56.20"
TOLERANCE = 0.3       # seconds; smaller skews are left alone
SSH = ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes"]


HOST_LIMIT = 1.0      # seconds the desktop itself may be off
NTP_SERVERS = ("time.windows.com", "pool.ntp.org")
NTP_EPOCH = 2208988800   # 1900 -> 1970


def host_offset(servers=NTP_SERVERS, clock=time.time, timeout=2.0):
    """Internet time minus desktop time in seconds (SNTP), or None when no server answers (offline)."""
    for server in servers:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                t_send = clock()
                s.sendto(b"\x1b" + 47 * b"\0", (server, 123))
                data = s.recv(512)
                t_reply = clock()
            if len(data) < 48 or data[1] == 0:      # stratum 0: the server refuses or is not synchronised
                continue
            sec, frac = struct.unpack("!II", data[40:48])
            if sec:
                return skew_from_exchange(t_send, sec - NTP_EPOCH + frac / 2**32, t_reply)
        except OSError:
            continue
    return None


def step_cmd(skew):
    """Remote command that moves the victim's clock by -skew seconds, measured on the victim itself."""
    return ("sudo -n python3 -c \"import subprocess, time; subprocess.run(['date', '-u', '-s', "
            f"'@%.3f' % (time.time() - {skew:.3f})], check=True, stdout=subprocess.DEVNULL)\"")


def skew_from_exchange(t_send, t_remote, t_reply):
    return t_remote - (t_send + t_reply) / 2


def ssh_probe(host=VICTIM, clock=time.time):
    """The victim's skew vs the desktop, timed on an open connection: the remote prints 'ready', waits for a line,
    then prints its time. Only that short exchange is timed, not the ssh login (seconds here), which made a plain
    `ssh host date` midpoint off by more than a second."""
    p = subprocess.Popen([*SSH, host, "echo ready; read x; date +%s.%N"], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True, bufsize=1)
    try:
        if p.stdout.readline().strip() != "ready":
            raise RuntimeError(f"no answer from {host}")
        t_send = clock()
        p.stdin.write("go\n")
        p.stdin.flush()
        remote = float(p.stdout.readline().strip())
        t_reply = clock()
    finally:
        p.stdin.close()
        p.wait(timeout=30)
    return skew_from_exchange(t_send, remote, t_reply)


def main(argv=None, run=subprocess.run, probe=ssh_probe, sleep=time.sleep, host=host_offset):
    off = host()
    if off is None:
        print("desktop clock not checked (no internet time)")
    elif abs(off) > HOST_LIMIT:
        print(f"desktop clock is {abs(off):.1f} s {'slow' if off > 0 else 'fast'}: sync it first (Windows: Settings > "
              "Time & language > Date & time > Sync now)")
        if "--force" not in (argv or []):
            return 1
    skew = probe()
    print(f"victim skew {skew:+.2f} s")
    if abs(skew) > TOLERANCE:
        run([*SSH, VICTIM, step_cmd(skew)], capture_output=True, text=True, timeout=30)
        skew = probe()
        print(f"victim stepped, skew now {skew:+.2f} s")
    run([*SSH, KALI, "sudo -n systemctl restart systemd-timesyncd"], capture_output=True, text=True, timeout=30)
    sleep(5)
    print("kali timesyncd restarted (syncs from the victim); check: bash deploy/lab-check.sh")
    return 0 if abs(skew) <= 1.0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
