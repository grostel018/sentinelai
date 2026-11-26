"""
ledger.py — the ground-truth log of every attack run, used to label recorded sessions.

Each generator (bot_session.py, run_agent.sh, the human playbook) appends one JSON line:
  {"run_id", "label", "tool", "user", "src_ip", "t_start", "t_end", "notes"}
victim/label_sessions.py later matches recorded sessions to these runs by user and time.

    python3 ledger.py append --label script --tool bot_session:recon --user testuser --t-start 1.0 --t-end 2.0
    python3 ledger.py show
"""

import argparse
import json
import os
import sys
import uuid

CLASSES = ("owner", "script", "human", "ai_agent")     # same order as victim/sessions.py
DEFAULT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ledger.jsonl")


def append(path, label, tool, user, t_start, t_end, notes="", src_ip="192.168.56.20"):
    if label not in CLASSES:
        raise ValueError(f"label must be one of {CLASSES}, got {label!r}")
    t_start, t_end = float(t_start), float(t_end)
    if t_end < t_start:
        raise ValueError("t_end is before t_start")
    row = {"run_id": uuid.uuid4().hex[:12], "label": label, "tool": tool, "user": user, "src_ip": src_ip,
           "t_start": t_start, "t_end": t_end, "notes": notes}
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")
    return row


def read(path):
    rows = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue            # half-written line after a crash
    except FileNotFoundError:
        pass
    return rows


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("action", choices=["append", "show"])
    p.add_argument("--path", default=DEFAULT_PATH)
    p.add_argument("--label")
    p.add_argument("--tool")
    p.add_argument("--user")
    p.add_argument("--t-start", type=float)
    p.add_argument("--t-end", type=float)
    p.add_argument("--notes", default="")
    p.add_argument("--src-ip", default="192.168.56.20")
    a = p.parse_args(argv)
    if a.action == "append":
        print(json.dumps(append(a.path, a.label, a.tool, a.user, a.t_start, a.t_end, a.notes, a.src_ip)))
    else:
        for r in read(a.path):
            print(f"{r['run_id']}  {r['label']:8} {r['user']:9} {r['t_end'] - r['t_start']:7.1f}s  {r['tool']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
