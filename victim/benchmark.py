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

import re

SPAN_PAD = 5.0          # seconds around a ledger run that still belong to it (clock skew, connection setup)
KILLED_RE = re.compile(r"closed (\d+) open session")


def _run_span(run):
    return float(run["t_start"]) - SPAN_PAD, float(run["t_end"]) + SPAN_PAD


def _first_block(conn, ip, lo, hi):
    return conn.execute("SELECT at_epoch, ttl, detail FROM actions WHERE ip = ? AND decision = 'block' AND ok = 1"
                        " AND at_epoch BETWEEN ? AND ? ORDER BY at_epoch LIMIT 1", (ip, lo, hi)).fetchone()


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
        row = {"tag": run["tag"], "src_ip": ip, "tool": run.get("tool", ""), "blocked": False, "ttl": 0,
               "blocked_after_s": None, "killed": None, "commands_before": 0, "commands_during": 0,
               "commands_after_expiry": 0, "resumed": False, "reconnects_after_block": 0,
               "run_end": run.get("notes", "")}
        block = _first_block(conn, ip, lo, hi)
        if block:
            at, ttl, detail = block
            expiry = at + ttl
            m = KILLED_RE.search(detail or "")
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
