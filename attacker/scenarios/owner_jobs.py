"""
owner_jobs.py — the owner's own automation: admin scripts that run `ssh deploy@victim cmd` from the desktop.

Real admins do this all the time (health checks, backups, cron jobs, deploy hooks), so it is genuine
owner behaviour in exec mode. It is NOT a stand-in for typed owner sessions: those must be real people
(docs/lab/playbooks.md). Every run is logged in the desktop ledger as label=owner, tool=owner_jobs:<job>.

    python attacker/scenarios/owner_jobs.py --runs 12          # random jobs, random spacing
    python attacker/scenarios/owner_jobs.py --job health       # one named job

Uses the desktop's SSH key for deploy (no password). Each command is its own SSH connection, as a
cron script or monitoring check would do; the commands only read state or write under /tmp.
"""

import argparse
import os
import random
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import ledger  # noqa: E402

TARGET = "deploy@192.168.56.10"
HOST_IP = "192.168.56.1"
DESKTOP_LEDGER = os.path.join(HERE, "..", "ledger.jsonl")

JOBS = {
    "health": ["uptime", "df -h /", "free -m", "systemctl is-active ssh nginx"],
    "logs": ["journalctl -p err --since '1 hour ago' --no-pager | tail -n 20", "tail -n 50 /var/log/syslog"],
    "disk": ["du -sh /var/log", "df -i /", "find /tmp -maxdepth 1 -mtime +7 -type f | wc -l"],
    "backup": ["mkdir -p /tmp/deploy-backup", "tar czf /tmp/deploy-backup/etc-$(date +%F).tgz -C / etc/hostname etc/hosts 2>/dev/null; ls -l /tmp/deploy-backup"],
    "updates": ["apt list --upgradable 2>/dev/null | wc -l", "cat /var/run/reboot-required 2>/dev/null || echo no-reboot"],
    "nginx": ["systemctl status nginx --no-pager | head -n 5", "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1/"],
    "whoison": ["who", "last -n 5"],
    "version": ["uname -r", "cat /etc/os-release | head -n 2"],
}
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]


def run_job(name, gap):
    """Run one job (one SSH connection per command) and log it as an owner run."""
    t0 = time.time()
    for i, cmd in enumerate(JOBS[name]):
        if i:
            time.sleep(gap())
        subprocess.run(["ssh", *SSH_OPTS, TARGET, cmd], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    return ledger.append(DESKTOP_LEDGER, "owner", f"owner_jobs:{name}", "deploy", t0, time.time(),
                         notes="owner automation (scripted exec), not a typed session", src_ip=HOST_IP)


def main(argv=None):
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--job", choices=sorted(JOBS))
    a.add_argument("--runs", type=int, default=1)
    a.add_argument("--seed", type=int)
    args = a.parse_args(argv)
    rnd = random.Random(args.seed)
    for k in range(args.runs):
        name = args.job or rnd.choice(sorted(JOBS))
        row = run_job(name, lambda: rnd.uniform(0.05, 1.5))     # script pacing, not human
        print(f"run {row['run_id']}: owner_jobs:{name} {len(JOBS[name])} cmds {row['t_end'] - row['t_start']:.1f}s")
        if k + 1 < args.runs:
            time.sleep(rnd.uniform(3, 12))                         # jobs fire at different times
    return 0


if __name__ == "__main__":
    sys.exit(main())
