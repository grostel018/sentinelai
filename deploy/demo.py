#!/usr/bin/env python3
"""
demo.py — one robust command to run the SentinelAI demo on the DESKTOP.

    python deploy/demo.py            # start dashboard + live pipeline
    python deploy/demo.py --stop     # stop them

It streams the victim's logs over SSH into the pipeline (ML + LLM on), blocks back on the
victim over SSH, and serves the dashboard. Unlike a PowerShell pipe, the SSH stream is wired
to the pipeline through an OS pipe here, so it behaves the same from any shell and needs no
execution-policy change.

Then run attacks from Kali and watch http://127.0.0.1:8787/ :
    bash attacker/attack_ssh.sh                                   # normal -> rules block it
    # slow brute force on a VALID user: stays under the rule thresholds, so only the ML flags it
    for i in $(seq 1 6); do hydra -l testuser -p wrong$i ssh://192.168.56.10 -t 1; sleep 25; done
"""

import argparse
import os
import signal
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VICTIM = "kali@192.168.56.10"
PIDFILE = os.path.join(ROOT, ".demo-pids")
TAIL = "tail -n0 -F /var/log/auth.log /var/log/nginx/access.log"


def stop():
    if not os.path.exists(PIDFILE):
        print("not running")
        return
    for line in open(PIDFILE):
        try:
            os.kill(int(line.strip()), signal.SIGTERM)
        except (ValueError, ProcessLookupError, OSError):
            pass
    os.remove(PIDFILE)
    print("demo stopped")


def main():
    ap = argparse.ArgumentParser(description="Run the SentinelAI demo")
    ap.add_argument("--stop", action="store_true")
    ap.add_argument("--port", default="8787")
    ap.add_argument("--db", default=os.path.join(ROOT, "sentinel-demo.db"))
    args = ap.parse_args()
    if args.stop:
        return stop()

    os.chdir(ROOT)
    for ext in ("", "-wal", "-shm"):
        try:
            os.remove(args.db + ext)
        except OSError:
            pass

    py = sys.executable
    cfg = os.path.join("deploy", "demo-config.toml")

    # 1) dashboard
    dash = subprocess.Popen([py, "victim/dashboard.py", "--db", args.db, "--port", args.port, "--config", cfg])
    # 2) ssh tail  ->  3) pipeline  (wired via an OS pipe, no shell involved)
    tail = subprocess.Popen(["ssh", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=15", VICTIM, TAIL],
                            stdout=subprocess.PIPE)
    pipe = subprocess.Popen([py, "victim/sentinel.py", "--stdin", "--config", cfg, "--db", args.db],
                            stdin=tail.stdout)
    tail.stdout.close()   # the pipeline now owns the read end

    with open(PIDFILE, "w") as f:
        f.write("\n".join(str(p.pid) for p in (dash, tail, pipe)))

    time.sleep(2)
    print("=" * 64)
    print(f"  Dashboard:  http://127.0.0.1:{args.port}/    (open this and record)")
    print("  Now run attacks from Kali, then watch the dashboard.")
    print("  Stop with:  python deploy/demo.py --stop   (or Ctrl-C here)")
    print("=" * 64)
    try:
        pipe.wait()
    except KeyboardInterrupt:
        pass
    finally:
        for p in (tail, pipe, dash):
            p.terminate()
        try:
            os.remove(PIDFILE)
        except OSError:
            pass


if __name__ == "__main__":
    main()
