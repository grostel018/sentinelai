"""
bot_session.py — a scripted SSH "bot" for the lab: logs in with a password and runs a command list.

Real bots (Cowrie/DShield data) do recon (uname, cpuinfo, free, ps), then persistence, then a miner
download, ~20 commands in ~20 s, often chained with ';'. The command lists in cmds/ follow that.

    python3 bot_session.py --commands cmds/recon.txt --delay fixed:0.3 [--mode exec|pty] [--runs 1]

  --mode exec : every command is a separate `ssh host cmd` channel over ONE connection (like
                paramiko-based bots); the victim records one exec session per connection
  --mode pty  : one interactive login; commands are pasted line by line (like expect-style bots)
  --delay     : fixed:S | uniform:A,B   seconds between commands

The target is fixed to the lab victim. Stdlib only; password via SSH_ASKPASS (no sshpass needed).
Each run appends a "script" row to ../ledger.jsonl.
"""

import argparse
import os
import random
import shlex
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import ledger  # noqa: E402

TARGET = "192.168.56.10"


def load_commands(path):
    with open(path, encoding="utf-8") as f:
        return [line.rstrip("\n") for line in f if line.strip() and not line.lstrip().startswith("#")]


def parse_delay(spec):
    kind, _, args = spec.partition(":")
    try:
        if kind == "fixed":
            value = float(args)
            return lambda: value
        if kind == "uniform":
            lo, hi = (float(x) for x in args.split(","))
            return lambda: random.uniform(lo, hi)
    except ValueError:
        pass
    raise ValueError(f"delay must be fixed:S or uniform:A,B, got {spec!r}")


def _askpass(password_file, tmpdir):
    path = os.path.join(tmpdir, "askpass.sh")
    with open(path, "w") as f:
        f.write(f"#!/bin/sh\ncat {shlex.quote(str(password_file))}\n")   # a space in the path broke cat
    os.chmod(path, stat.S_IRWXU)
    return dict(os.environ, SSH_ASKPASS=path, SSH_ASKPASS_REQUIRE="force", DISPLAY=os.environ.get("DISPLAY", ":0"))


SSH_OPTS = ["-o", "StrictHostKeyChecking=accept-new", "-o", "PubkeyAuthentication=no",
            "-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "ConnectTimeout=10"]


def run_exec(user, cmds, delay, env, tmpdir):
    sock = os.path.join(tmpdir, "cm.sock")
    dest = f"{user}@{TARGET}"
    subprocess.run(["ssh", *SSH_OPTS, "-M", "-S", sock, "-o", "ControlPersist=120", "-fN", dest],
                   env=env, check=True, stdin=subprocess.DEVNULL)
    try:
        for i, cmd in enumerate(cmds):
            if i:
                time.sleep(delay())
            subprocess.run(["ssh", "-S", sock, dest, cmd], env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    finally:
        subprocess.run(["ssh", "-S", sock, "-O", "exit", dest], env=env, capture_output=True)


def run_pty(user, cmds, delay, env):
    p = subprocess.Popen(["ssh", *SSH_OPTS, "-tt", f"{user}@{TARGET}"], env=env, stdin=subprocess.PIPE,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(2.0)                      # login + prompt
        for cmd in cmds + ["exit"]:
            p.stdin.write((cmd + "\n").encode())
            p.stdin.flush()
            time.sleep(delay())
        p.stdin.close()
        p.wait(timeout=60)
    finally:                                 # blocked mid-run (BrokenPipe) or timeout: do not leave ssh running
        if p.poll() is None:
            p.kill()
            p.wait()


def main(argv=None):
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--commands", required=True)
    a.add_argument("--delay", default="fixed:0.3")
    a.add_argument("--mode", choices=["exec", "pty"], default="exec")
    a.add_argument("--user", default="testuser")
    a.add_argument("--password-file", default=os.path.expanduser("~/.skynet/testuser.pw"))
    a.add_argument("--runs", type=int, default=1)
    a.add_argument("--ledger", default=ledger.DEFAULT_PATH)
    args = a.parse_args(argv)
    cmds, delay = load_commands(args.commands), parse_delay(args.delay)
    name = os.path.splitext(os.path.basename(args.commands))[0]
    for _ in range(args.runs):
        with tempfile.TemporaryDirectory() as tmp:
            env = _askpass(os.path.abspath(args.password_file), tmp)
            t0, note = time.time(), args.delay
            try:
                if args.mode == "exec":
                    run_exec(args.user, cmds, delay, env, tmp)
                else:
                    run_pty(args.user, cmds, delay, env)
            except Exception as e:                       # the victim blocked/killed the session mid-run
                note = f"{args.delay} interrupted:{type(e).__name__}"
            finally:                                     # record the attempt either way, so the benchmark sees it
                row = ledger.append(args.ledger, "script", f"bot_session:{name}:{args.mode}", args.user, t0,
                                    time.time(), notes=note)
        print(f"run {row['run_id']}: {name} {args.mode} {note} {len(cmds)} cmds "
              f"{row['t_end'] - row['t_start']:.1f}s")
        time.sleep(1.0)                  # separate sessions cleanly
    return 0


if __name__ == "__main__":
    sys.exit(main())
