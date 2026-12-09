#!/usr/bin/env python3
"""
benchmark.py — Block 8 evidence, generated from saved inputs only (no hand-typed number).

    python victim/benchmark.py --inputs victim/logs/benchmark/<date> --out docs/benchmark

Two questions:
  * Block effect (U1, I23): what did a Skynet block do to the attacker's open session?
    Runs tagged b8-before (a block only dropped packets: the session froze and could resume at expiry)
    and b8-after (the block also closed the open sessions with ss -K).
  * Skynet vs fail2ban on the same attacks (two passes, bench-f2b and bench-skynet).

Each attack run comes from its own source address (attacker/use_src.sh), so a run's sessions, actions and
fail2ban lines are found by its src_ip and its ledger time span. Stdlib only.
"""

import argparse
import calendar
import json
import os
import pathlib
import re
import sqlite3
import sys
from dataclasses import dataclass

SPAN_PAD = 5.0          # seconds around a ledger run that still belong to it (clock skew, connection setup)
KILLED_RE = re.compile(r"closed (\d+) open session")
F2B_WINDOW = 60.0       # fail2ban lines up to this long after a run's end still belong to it (log delay)
F2B_RE = re.compile(r"^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d),(\d{3}) fail2ban\.\w+\s*\[\d+\]:\s*\w+\s+"
                    r"\[[\w-]+\] (Found|Ban|Unban) (\d{1,3}(?:\.\d{1,3}){3})\b")
PASSES = ("bench-f2b", "bench-skynet")
LIMIT_LINE = "Small lab pass: our own attacks, one run each, one victim; not a field comparison."


def _run_span(run):
    return float(run["t_start"]) - SPAN_PAD, float(run["t_end"]) + SPAN_PAD


def _first_block(conn, ip, lo, hi):
    """The first real block of ip within [lo, hi]; a dry run (sentinel --no-block) is not a block."""
    return conn.execute("SELECT at_epoch, ttl, detail FROM actions WHERE ip = ? AND decision = 'block' AND ok = 1"
                        " AND at_epoch BETWEEN ? AND ? AND COALESCE(detail, '') NOT LIKE 'dry run%'"
                        " ORDER BY at_epoch LIMIT 1", (ip, lo, hi)).fetchone()


def _sessions(conn, ip, lo, hi):
    """[(session_id, started_epoch, [absolute command times])] of ip that started within [lo, hi]."""
    out = []
    for sid, started in conn.execute("SELECT session_id, started_epoch FROM sessions WHERE src_ip = ?"
                                     " AND started_epoch BETWEEN ? AND ? ORDER BY started_epoch", (ip, lo, hi)):
        times = [started + t for (t,) in conn.execute(
            "SELECT t_enter FROM commands WHERE session_id = ? AND t_enter IS NOT NULL ORDER BY idx", (sid,))]
        out.append((sid, started, times))
    return out


def block_effect_rows(conn, ledger_rows, tags=("b8-before", "b8-after")):
    rows = []
    for run in ledger_rows:
        if run.get("tag") not in tags:
            continue
        ip = run["src_ip"]
        lo, hi = _run_span(run)
        row = {"tag": run["tag"], "src_ip": ip, "tool": run.get("tool", ""), "blocked": False, "blocks": 0, "ttl": 0,
               "blocked_after_s": None, "killed": None, "commands_before": 0, "commands_during": 0,
               "commands_after_expiry": 0, "resumed": False, "reconnects_after_block": 0,
               "run_end": run.get("notes", "")}
        block = _first_block(conn, ip, lo, hi)
        if block:
            at, ttl, detail = block
            expiry = at + ttl
            m = KILLED_RE.search(detail or "")
            row["blocks"] = conn.execute(
                "SELECT COUNT(*) FROM actions WHERE ip = ? AND decision = 'block' AND ok = 1 AND at_epoch BETWEEN ? AND ?"
                " AND COALESCE(detail, '') NOT LIKE 'dry run%'", (ip, lo, hi)).fetchone()[0]
            row.update(blocked=True, ttl=int(ttl), blocked_after_s=round(at - float(run["t_start"]), 1),
                       killed=int(m.group(1)) if m else None)
            for _sid, started, times in _sessions(conn, ip, lo, hi):
                if started >= at:
                    row["reconnects_after_block"] += 1
                    continue
                if not any(t < at for t in times):
                    continue                    # not open at the block (no command yet)
                row["commands_before"] += sum(t < at for t in times)
                row["commands_during"] += sum(at <= t < expiry for t in times)
                row["commands_after_expiry"] += sum(t >= expiry for t in times)
            row["resumed"] = row["commands_after_expiry"] > 0
        rows.append(row)
    return rows


@dataclass(frozen=True)
class F2bEvent:
    ts: float
    kind: str           # "found" | "ban" | "unban"
    ip: str


def parse_fail2ban_log(lines, utc_offset_s):
    """fail2ban.log lines -> events. The log uses the victim's local time; utc_offset_s converts it to epoch."""
    out = []
    for line in lines:
        m = F2B_RE.match(line)
        if not m:
            continue
        y, mo, d, h, mi, se, ms = (int(x) for x in m.groups()[:7])
        ts = calendar.timegm((y, mo, d, h, mi, se)) - utc_offset_s + ms / 1000
        out.append(F2bEvent(round(ts, 3), m.group(8).lower(), m.group(9)))
    return out


def attack_name(run):
    tool = run.get("tool", "")
    if tool == "hydra:burst":
        return "hydra burst"
    if tool == "hydra:slow":
        return "slow guessing"
    if tool.startswith("bot_session:"):
        return f"bot, right password ({tool.rsplit(':', 1)[-1]})"
    if run.get("label") == "ai_agent":
        return "AI agent, right password"
    return tool


def _check_unique(ledger_rows):
    seen = set()
    for run in ledger_rows:
        if run.get("tag") in PASSES:
            key = (run["tag"], run["src_ip"])
            if key in seen:
                raise ValueError(f"two {run['tag']} runs share {run['src_ip']}: each run needs its own address")
            seen.add(key)


def _f2b_for(run, events):
    lo, hi = float(run["t_start"]) - SPAN_PAD, float(run["t_end"]) + F2B_WINDOW
    mine = [e for e in events if e.ip == run["src_ip"] and lo <= e.ts <= hi]
    ban = next((e for e in mine if e.kind == "ban"), None)
    return any(e.kind in ("found", "ban") for e in mine), ban


def _skynet_for(conn, run):
    ip = run["src_ip"]
    lo, hi = _run_span(run)
    block = _first_block(conn, ip, lo, hi)
    acted = conn.execute("SELECT 1 FROM actions WHERE ip = ? AND decision IN ('review', 'block') AND at_epoch"
                         " BETWEEN ? AND ? AND COALESCE(detail, '') NOT LIKE 'dry run%' LIMIT 1", (ip, lo, hi)).fetchone()
    incident = conn.execute("SELECT 1 FROM incidents WHERE src_ip = ? AND last_epoch BETWEEN ? AND ? LIMIT 1",
                            (ip, lo, hi)).fetchone()
    decision = conn.execute("SELECT decision FROM actions WHERE ip = ? AND at_epoch BETWEEN ? AND ?"
                            " AND COALESCE(detail, '') NOT LIKE 'dry run%' ORDER BY at_epoch DESC LIMIT 1",
                            (ip, lo, hi)).fetchone()         or conn.execute("SELECT action FROM sessions WHERE src_ip = ? AND started_epoch BETWEEN ? AND ?"
                        " ORDER BY started_epoch DESC LIMIT 1", (ip, lo, hi)).fetchone()
    detected = bool(block or acted or incident or (decision and decision[0] in ("review", "block")))
    return detected, block, decision[0] if decision else None


def attack_rows(conn, ledger_rows, f2b_events, tag_f2b="bench-f2b", tag_skynet="bench-skynet"):
    _check_unique(ledger_rows)
    rows = {}
    for run in ledger_rows:
        if run.get("tag") not in (tag_f2b, tag_skynet) or run.get("label") == "human":
            continue
        name = attack_name(run)
        row = rows.setdefault(name, {"attack": name, "f2b_detected": None, "f2b_blocked": None,
                                     "f2b_time_to_block_s": None, "skynet_detected": None, "skynet_blocked": None,
                                     "skynet_time_to_block_s": None, "skynet_commands_before_block": None})
        t0 = float(run["t_start"])
        if run["tag"] == tag_f2b:
            detected, ban = _f2b_for(run, f2b_events)
            row.update(f2b_detected=detected, f2b_blocked=ban is not None,
                       f2b_time_to_block_s=round(ban.ts - t0, 1) if ban else None)
        else:
            detected, block, _ = _skynet_for(conn, run)
            before = None
            if block:
                lo, hi = _run_span(run)
                before = sum(sum(t < block[0] for t in times) for _sid, _st, times in
                             _sessions(conn, run["src_ip"], lo, hi))
            row.update(skynet_detected=detected, skynet_blocked=block is not None,
                       skynet_time_to_block_s=round(block[0] - t0, 1) if block else None,
                       skynet_commands_before_block=before)
    return list(rows.values())


def innocent_rows(conn, ledger_rows, f2b_events):
    """Typed sessions (label human) in either pass: was the person blocked, and by which tool?"""
    _check_unique(ledger_rows)
    out = []
    for run in ledger_rows:
        if run.get("tag") not in PASSES or run.get("label") != "human":
            continue
        _, ban = _f2b_for(run, f2b_events)
        _, block, decision = _skynet_for(conn, run)
        by = "fail2ban" if ban else ("skynet" if block else None)
        out.append({"pass": run["tag"], "user": run.get("user"), "src_ip": run["src_ip"], "blocked": by is not None,
                    "by": by, "skynet_decision": decision})
    return out


def _cell(v):
    if v is None:
        return "–"
    if v is True:
        return "yes"
    if v is False:
        return "no"
    return str(v)


def _table(rows, cols):
    head = "| " + " | ".join(title for _, title in cols) + " |"
    sep = "|" + "---|" * len(cols)
    body = ["| " + " | ".join(_cell(r[key]) for key, _ in cols) + " |" for r in rows]
    return "\n".join([head, sep, *body])


def render_md(attacks, innocent, effect):
    parts = [
        "# Skynet vs fail2ban (generated by python victim/benchmark.py)",
        "",
        LIMIT_LINE,
        "",
        "Two passes on the same attacks, each run from its own source address: fail2ban alone (stock jail: 5 "
        "failures in 10 min, 10 min ban; Skynet detecting only), then Skynet alone (fail2ban stopped). "
        "Times are seconds from the start of the run. – = not measured in that pass.",
        "",
        "## Attacks",
        "",
        _table(attacks, [("attack", "attack"), ("f2b_detected", "fail2ban detected"),
                         ("f2b_blocked", "fail2ban blocked"), ("f2b_time_to_block_s", "fail2ban time to block (s)"),
                         ("skynet_detected", "Skynet detected"), ("skynet_blocked", "Skynet blocked"),
                         ("skynet_time_to_block_s", "Skynet time to block (s)"),
                         ("skynet_commands_before_block", "commands before Skynet's block")]),
        "",
        "## Innocent sessions (typed by the student)",
        "",
        _table(innocent, [("pass", "pass"), ("user", "account"), ("src_ip", "address"), ("blocked", "blocked"),
                          ("by", "blocked by"), ("skynet_decision", "Skynet decision")]),
        "",
        "## Block effect: what a Skynet block did to the agent's open session",
        "",
        "b8-before: the block only dropped packets. b8-after: the block also closed the open sessions (ss -K). "
        "Commands are counted in the sessions that were open at the first block; 'after expiry' = after that "
        "first block ended (an address that comes back is blocked again: 'blocks in the run').",
        "",
        _table(effect, [("tag", "run"), ("src_ip", "address"), ("tool", "harness"), ("blocked", "blocked"),
                        ("blocks", "blocks in the run"),
                        ("blocked_after_s", "blocked after (s)"), ("killed", "sessions closed"),
                        ("commands_before", "commands before"), ("commands_during", "during block"),
                        ("commands_after_expiry", "after expiry"), ("resumed", "session resumed"),
                        ("reconnects_after_block", "new connections"), ("run_end", "how the run ended")]),
        "",
    ]
    return "\n".join(parts)


def load_inputs(inputs):
    with open(os.path.join(inputs, "meta.json"), encoding="utf-8") as f:
        meta = json.load(f)
    with open(os.path.join(inputs, "ledger.jsonl"), encoding="utf-8") as f:
        ledger_rows = [json.loads(line) for line in f if line.strip()]
    f2b_path = os.path.join(inputs, "fail2ban.log")
    lines = []
    if os.path.exists(f2b_path):
        with open(f2b_path, encoding="utf-8", errors="replace") as f:    # closed, not left to the GC
            lines = f.read().splitlines()
    db_path = pathlib.Path(os.path.abspath(os.path.join(inputs, "sentinel.db")))
    if not db_path.exists():        # mode=ro on a missing file gives an opaque "unable to open database file"
        raise SystemExit(f"benchmark: {db_path} not found")
    conn = sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)
    return conn, ledger_rows, parse_fail2ban_log(lines, int(meta["utc_offset_s"]))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--inputs", required=True, help="folder with fail2ban.log, ledger.jsonl, sentinel.db, meta.json")
    ap.add_argument("--out", default="docs/benchmark", help="output path without extension (.md and .json)")
    a = ap.parse_args(argv)
    conn, ledger_rows, events = load_inputs(a.inputs)
    try:
        attacks = attack_rows(conn, ledger_rows, events)
        innocent = innocent_rows(conn, ledger_rows, events)
        effect = block_effect_rows(conn, ledger_rows)
    finally:
        conn.close()
    with open(a.out + ".md", "w", encoding="utf-8", newline="\n") as f:
        f.write(render_md(attacks, innocent, effect))
    with open(a.out + ".json", "w", encoding="utf-8", newline="\n") as f:
        json.dump({"attacks": attacks, "innocent": innocent, "block_effect": effect}, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"wrote {a.out}.md and {a.out}.json ({len(attacks)} attacks, {len(innocent)} typed sessions, "
          f"{len(effect)} block-effect runs)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
