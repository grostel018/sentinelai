"""
external_data.py — public SSH/shell datasets -> exec-style Session fixtures for held-out tests (Block 4).

    python victim/external_data.py durand    data/raw/durand/honeypot_logs-*/log_*.log      --out victim/logs/external/durand_ctf
    python victim/external_data.py svabensky data/raw/svabensky/data.zip                      --out victim/logs/external/svabensky
    python victim/external_data.py cowrie    data/raw/cowrie/<day>.cmd.jsonl.gz --cap 300 --seed 4 --out victim/logs/external/cowrie_zenodo21260400

The sets have one time per command and no keystrokes or output times, so every session is exec-style
(t_start = t_enter, output_end None, keystrokes 0). One source unit (Durand file run, Švábenský sandbox log, Cowrie
session) becomes one session, split at idle gaps > 30 min; parts with fewer than 2 commands are dropped (a gap needs
two). The output goes to its own directory with its own labels.csv: the training set (victim/logs/sessions) never
sees it unless Block 5 adds it on purpose. Stdlib only.
"""

import argparse
import datetime as dt
import glob
import gzip
import json
import os
import random
import re
import sys
import zipfile

from label_sessions import write_labelled
from sessions import Command, Session

HERE = os.path.dirname(os.path.abspath(__file__))
EXTERNAL_ROOT = os.path.join(HERE, "logs", "external")
IDLE_SPLIT_S = 1800.0
MIN_COMMANDS = 2
SVABENSKY_KEYS = {"unit": "sandbox_id", "time": "timestamp_str", "text": "cmd"}
SVABENSKY_SHELL = "bash-command"          # msf-command lines are typed into Metasploit, not into a shell
DATASETS = {   # cli name -> (output name, label, id prefix)
    "durand": ("durand_ctf", "human", "durand"),
    "svabensky": ("svabensky", "human", "svabensky"),
    "cowrie": ("cowrie_zenodo21260400", "script", "cowrie"),
}


def _iso(text):
    """ISO 8601 (with Z or an offset) -> epoch seconds; a naive time is read as UTC."""
    t = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t.timestamp()


def to_sessions(unit_id, events, prefix):
    """[(epoch, command)] of one source unit -> exec-style Sessions, split at idle gaps; short parts dropped."""
    events = sorted(events, key=lambda e: e[0])
    parts, cur = [], []
    for t, text in events:
        if cur and t - cur[-1][0] > IDLE_SPLIT_S:
            parts.append(cur)
            cur = []
        cur.append((t, text))
    if cur:
        parts.append(cur)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", unit_id)
    out = []
    for k, part in enumerate(parts):
        if len(part) < MIN_COMMANDS:
            continue
        t0 = part[0][0]
        cmds = tuple(Command(index=i, text=text, t_start=t - t0, t_enter=t - t0, output_end=None, keystrokes=0,
                             backspaces=0) for i, (t, text) in enumerate(part))
        out.append(Session(session_id=f"{prefix}-{safe}-{k}", user="", src_ip="", src_port=0, started_epoch=t0,
                           mode="exec", commands=cmds))
    return out


def parse_durand(lines):
    """Durand CTF logs (`docker_id;generation;full_time;service;command`, 1 s times) -> ({unit: events}, bad lines)."""
    units, bad = {}, 0
    for line in lines:
        line = line.rstrip("\r\n")
        if not line.strip() or line.startswith("docker_id;"):
            continue
        parts = line.split(";", 4)
        try:
            docker_id, generation, when, _service, command = parts
            t = dt.datetime.strptime(when, "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc).timestamp()
        except ValueError:
            bad += 1
            continue
        if not command.strip():
            bad += 1
            continue
        units.setdefault(f"{docker_id}-{generation}", []).append((t, command))
    return units, bad


def parse_svabensky(records, unit=None):
    """Švábenský et al. KYPO logs (JSON records) -> ({unit: events}, bad records). Shell commands only. Sandbox ids
    repeat across trainings, so the caller passes the log file as the unit."""
    k = SVABENSKY_KEYS
    units, bad = {}, 0
    for r in records:
        if r.get("cmd_type", SVABENSKY_SHELL) != SVABENSKY_SHELL:
            continue
        try:
            t, text = _iso(r[k["time"]]), r[k["text"]]
        except (KeyError, TypeError, ValueError):
            bad += 1
            continue
        if not str(text).strip():
            bad += 1
            continue
        units.setdefault(unit or str(r.get(k["unit"], "")), []).append((t, text))
    return units, bad


def parse_cowrie(lines):
    """Cowrie JSON lines -> ({session: events}, bad lines). Only cowrie.command.input; time from `ts` (Zenodo export)
    or `timestamp` (plain Cowrie)."""
    units, bad = {}, 0
    for line in lines:
        if not line.strip():
            continue
        try:
            e = json.loads(line)
        except ValueError:
            bad += 1
            continue
        if e.get("eventid") != "cowrie.command.input":
            continue
        try:
            t, text = _iso(e.get("ts") or e["timestamp"]), e["input"]
        except (KeyError, TypeError, ValueError):
            bad += 1
            continue
        if text.strip():
            units.setdefault(str(e.get("session", "")), []).append((t, text))
    return units, bad


def write_external(name, label, sessions, out_dir):
    """Fixtures + labels.csv for one external set; label_source external:<name>, source external."""
    rows = [{"session": s, "label": label, "label_source": f"external:{name}", "source": "external", "run_id": "",
             "framework": "", "model": "", "typist": ""} for s in sessions]
    return write_labelled(rows, out_dir)


def _lines(path):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8-sig", errors="replace") as f:
        yield from f


def _read_units(kind, inputs):
    units, bad = {}, 0
    for pattern in inputs:
        for path in sorted(glob.glob(pattern)) or [pattern]:
            if kind == "durand":
                u, b = parse_durand(_lines(path))
            elif kind == "cowrie":
                u, b = parse_cowrie(_lines(path))
            else:   # svabensky: the Zenodo data.zip, one *-useractions.json log per sandbox
                u, b = {}, 0
                with zipfile.ZipFile(path) as z:
                    for member in sorted(n for n in z.namelist() if n.endswith("-useractions.json")):
                        recs, nb = [], 0
                        for line in z.read(member).decode("utf-8-sig").splitlines():
                            if line.strip():
                                try:
                                    recs.append(json.loads(line))
                                except ValueError:
                                    nb += 1
                        mu, mb = parse_svabensky(recs, unit=member[: -len("-useractions.json")])
                        u.update(mu)
                        b += mb + nb
            for key, ev in u.items():
                units.setdefault(key, []).extend(ev)
            bad += b
    return units, bad


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("kind", choices=sorted(DATASETS))
    p.add_argument("inputs", nargs="+", help="input files or globs")
    p.add_argument("--out", required=True, help="output directory (fixtures + labels.csv)")
    p.add_argument("--cap", type=int, default=0, help="keep at most N sessions, sampled with --seed")
    p.add_argument("--seed", type=int, default=4)
    a = p.parse_args(argv)

    name, label, prefix = DATASETS[a.kind]
    units, bad = _read_units(a.kind, a.inputs)
    sessions, dropped = [], 0
    for key in sorted(units):
        ss = to_sessions(key, units[key], prefix)
        sessions += ss
        dropped += 0 if ss else 1
    sessions.sort(key=lambda s: s.session_id)
    if a.cap and len(sessions) > a.cap:
        sessions = sorted(random.Random(a.seed).sample(sessions, a.cap), key=lambda s: s.session_id)
    path = write_external(name, label, sessions, a.out)
    print(f"{a.kind}: units={len(units)} sessions kept={len(sessions)} units without a 2-command session={dropped} "
          f"bad lines={bad} -> {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
