"""
label_sessions.py — give recorded sessions their ground-truth class from the attack ledger.

A session gets a ledger run's label when its user matches and its start time falls inside the run
(t_start - 5 s .. t_end + 5 s). Owner sessions (user deploy from the host 192.168.56.1) with no ledger
line are "owner". Everything else stays None and is reported, never guessed; that includes sessions
that fall inside two runs with different labels.

Ledger times come from the attacker's clock and session times from the victim's, so the script also
prints the median start offset. A few seconds positive is the SSH connect time; a negative offset means
the clocks drifted. Fix the clocks, don't widen the window.

    python3 label_sessions.py --rec-dir /var/log/skynet-sessions --ledger ledger.jsonl \
        --out logs/sessions
"""

import argparse
import csv
import dataclasses
import glob
import json
import math
import os
import re
import statistics
import sys

from sessions import CLASSES, load_dir, load_fixture, save_fixture

WINDOW_S = 5.0
OWNER_IP = "192.168.56.1"
OWNER_USER = "deploy"
CSV_NAME = "labels.csv"
CSV_FIELDS = ("session_id", "label", "run_id", "user", "src_ip", "started_epoch", "mode", "n_commands", "fixture")


def read_ledger(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue                # half-written line after a crash
    return rows


def _valid_runs(ledger):
    runs = []
    for r in ledger:
        try:
            label, user, t0, t1 = r["label"], r["user"], float(r["t_start"]), float(r["t_end"])
        except (KeyError, TypeError, ValueError, IndexError):
            continue
        if isinstance(label, str) and label in CLASSES and math.isfinite(t0) and math.isfinite(t1) and t0 <= t1:
            runs.append((label, user, t0, t1, str(r.get("run_id", ""))))
    return runs


def _hits(session, runs, window):
    return [r for r in runs if r[1] == session.user and r[2] - window <= session.started_epoch <= r[3] + window]


def match(sessions, ledger, owner_ip=OWNER_IP, owner_user=OWNER_USER, window=WINDOW_S):
    """Return the sessions with label set from the ledger (or the owner rule); unknown ones get None."""
    runs = _valid_runs(ledger)
    out = []
    for s in sessions:
        labels = {r[0] for r in _hits(s, runs, window)}
        if len(labels) == 1:
            label = labels.pop()
        elif not labels and s.src_ip == owner_ip and s.user == owner_user:
            label = "owner"
        else:
            label = None
        out.append(dataclasses.replace(s, label=label))
    return out


def run_of(session, ledger, window=WINDOW_S):
    """The ledger run a session belongs to: the latest matching run that started before the session
    (back-to-back runs overlap inside the +-window), else the closest one. "" when no run matches.
    Training groups by this id so sessions of one run never land on both sides of a split."""
    hits = _hits(session, _valid_runs(ledger), window)
    if not hits:
        return ""
    before = [r for r in hits if r[2] <= session.started_epoch]
    best = max(before, key=lambda r: r[2]) if before else min(hits, key=lambda r: abs(r[2] - session.started_epoch))
    return best[4]


def unmatched(sessions):
    return [s for s in sessions if s.label is None]


def lost_labels(before, after):
    """Sessions that had a label (e.g. in an old fixture) and have none now: usually a ledger left out."""
    had = {s.session_id: s.label for s in before if s.label is not None}
    return [s for s in after if s.label is None and s.session_id in had]


def clock_offset(sessions, ledger, window=WINDOW_S):
    """Median of (session start - nearest matching run start) over ledger-matched sessions, or None."""
    runs = _valid_runs(ledger)
    offsets = []
    for s in sessions:
        hits = _hits(s, runs, window)
        if hits:
            offsets.append(min((s.started_epoch - r[2] for r in hits), key=abs))
    return statistics.median(offsets) if offsets else None


def fixture_name(session_id):
    return re.sub(r"[^A-Za-z0-9._-]", "_", session_id) + ".json"


def write_labelled(sessions, out_dir, ledger=()):
    """Save each labelled session as a fixture in out_dir and rewrite out_dir/labels.csv. Returns the csv path."""
    os.makedirs(out_dir, exist_ok=True)
    rows, used = [], set()
    for s in sorted(sessions, key=lambda x: x.started_epoch):
        if s.label is None:
            continue
        name, n = fixture_name(s.session_id), 1
        while name in used:                       # two ids that sanitise to the same file name
            n += 1
            name = fixture_name(s.session_id)[: -len(".json")] + f"~{n}.json"
        used.add(name)
        save_fixture(s, os.path.join(out_dir, name))
        rows.append({"session_id": s.session_id, "label": s.label, "run_id": run_of(s, ledger),
                     "user": s.user, "src_ip": s.src_ip,
                     "started_epoch": f"{s.started_epoch:.3f}", "mode": s.mode,
                     "n_commands": len(s.commands), "fixture": name})
    path = os.path.join(out_dir, CSV_NAME)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    return path


def _load_inputs(rec_dirs, fixture_globs):
    by_id = {}
    for d in rec_dirs:
        for s in load_dir(d):
            by_id[s.session_id] = s
    for pattern in fixture_globs:
        for p in glob.glob(pattern):
            try:
                s = load_fixture(p)
            except (OSError, ValueError, TypeError, KeyError):
                continue
            by_id.setdefault(s.session_id, s)       # a fresh recording beats an old fixture
    return sorted(by_id.values(), key=lambda s: s.started_epoch)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rec-dir", action="append", default=[], help="recording directory (repeatable)")
    p.add_argument("--fixtures", action="append", default=[], help="glob of existing fixture JSON files")
    p.add_argument("--ledger", action="append", default=[], help="ledger.jsonl (repeatable: Kali + host)")
    p.add_argument("--out", required=True, help="where labelled fixtures and labels.csv go")
    p.add_argument("--owner-ip", default=OWNER_IP)
    a = p.parse_args(argv)

    for path in a.ledger + a.rec_dir:
        if not os.path.exists(path):
            p.error(f"not found: {path}")
    sessions = _load_inputs(a.rec_dir, a.fixtures)
    ledger = [row for path in a.ledger for row in read_ledger(path)]
    labelled = match(sessions, ledger, owner_ip=a.owner_ip)
    lost = lost_labels(sessions, labelled)
    path = write_labelled(labelled, a.out, ledger)

    counts = {c: sum(1 for s in labelled if s.label == c) for c in CLASSES}
    print(f"{len(sessions)} sessions, {len(ledger)} ledger runs -> {path}")
    print("  " + "  ".join(f"{c}={n}" for c, n in counts.items()) + f"  total={sum(counts.values())}")
    off = clock_offset(labelled, ledger)
    if off is not None:
        # positive is normal: runs log t_start before the SSH handshake. Negative means the victim clock is behind.
        warn = "  WARNING: victim clock behind the ledger clock, check the VM clocks" if off < -WINDOW_S / 2 else ""
        print(f"  median start offset (victim session - ledger run, includes SSH connect time): {off:+.2f} s{warn}")
    if lost:
        print(f"  WARNING: {len(lost)} session(s) lost their previous label; did you pass every ledger "
              f"(Kali, host, backfill)? " + ", ".join(s.session_id for s in lost))
    left = unmatched(labelled)
    if left:
        print(f"  {len(left)} unlabelled (not saved):")
        for s in left:
            print(f"    {s.session_id}  user={s.user} ip={s.src_ip} start={s.started_epoch:.1f} cmds={len(s.commands)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
