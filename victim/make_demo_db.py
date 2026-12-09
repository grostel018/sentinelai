#!/usr/bin/env python3
"""
make_demo_db.py — build the committed demo database the dashboard replays with --demo (Block 7, R2).

    python victim/make_demo_db.py <victim sentinel.db> [victim/demo/skynet-demo.db]

Copies the victim's database, keeping only what happened inside the lab network (192.168.56.0/24 by
default): events, incidents, actions, logins, sessions and per-IP windows from lab addresses, plus every row
tied to a kept session, window or action. Rows from any other address (e.g. the desktop's Tailscale address)
are dropped. The result is one plain SQLite file (journal_mode=DELETE, vacuumed), so it opens read-only from
a fresh clone with no -wal/-shm files. Standard library only.
"""

import ipaddress
import os
import pathlib
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import db  # noqa: E402

DEFAULT_OUT = os.path.join(HERE, "demo", "skynet-demo.db")

# table -> the column holding a source address (filtered by network)
BY_ADDRESS = {"events": "src_ip", "incidents": "src_ip", "actions": "ip", "logins": "src_ip",
              "sessions": "src_ip", "ip_windows": "src_ip", "block_effects": "ip"}
# table -> (column, parent table, parent key): kept only when the parent row was kept
BY_PARENT = {"commands": ("session_id", "sessions", "session_id"),
             "beliefs": ("session_id", "sessions", "session_id"),
             "bait_hits": ("session_id", "sessions", "session_id"),
             "window_beliefs": ("window_id", "ip_windows", "window_id"),
             "selfchecks": ("action_id", "actions", "id")}
ORDER = ("events", "incidents", "actions", "logins", "sessions", "ip_windows", "block_effects",
         "commands", "beliefs", "bait_hits", "window_beliefs", "selfchecks")


def _in_net(value, net):
    try:
        return ipaddress.ip_address(value) in net
    except (TypeError, ValueError):
        return False


def make_demo(src, dst, keep_net="192.168.56.0/24"):
    """Write the filtered copy of src to dst (replacing it) and return the number of rows kept per table."""
    net = ipaddress.ip_network(keep_net)
    if os.path.abspath(src) == os.path.abspath(dst):
        # dst is deleted first, so src == dst would destroy the only copy (audit 2026-12-09)
        raise ValueError(f"source and destination are the same file: {src}")
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(dst + suffix):
            os.remove(dst + suffix)
    # as_uri() percent-encodes '?', '#' and spaces, which a raw f"file:{src}" would read as URI syntax
    source = sqlite3.connect(pathlib.Path(os.path.abspath(src)).as_uri() + "?mode=ro", uri=True)
    source.row_factory = sqlite3.Row
    out = db.connect(dst)
    src_tables = {r[0] for r in source.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    kept_keys, counts = {}, {}
    for table in ORDER:
        if table not in src_tables:
            counts[table] = 0
            continue
        dst_cols = [r[1] for r in out.execute(f"PRAGMA table_info({table})")]
        cols = [c for c in dst_cols if c in {r[1] for r in source.execute(f"PRAGMA table_info({table})")}]
        rows = []
        for r in source.execute(f"SELECT {', '.join(cols)} FROM {table}"):
            r = dict(r)
            if table in BY_ADDRESS and not _in_net(r[BY_ADDRESS[table]], net):
                continue
            if table in BY_PARENT:
                col, parent, _ = BY_PARENT[table]
                if r[col] not in kept_keys.get(parent, set()):
                    continue
            if table == "actions" and r.get("incident_id") is not None \
                    and r["incident_id"] not in kept_keys.get("incidents", set()):
                r["incident_id"] = None
            rows.append(r)
        out.executemany(f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                        [tuple(r[c] for c in cols) for r in rows])
        key = {"sessions": "session_id", "ip_windows": "window_id", "actions": "id", "incidents": "id"}.get(table)
        if key:
            kept_keys[table] = {r[key] for r in rows}
        counts[table] = len(rows)
    out.commit()
    source.close()
    out.execute("PRAGMA journal_mode=DELETE")
    out.execute("VACUUM")
    out.close()
    return counts


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0 if argv else 2
    dst = argv[1] if len(argv) > 1 else DEFAULT_OUT
    counts = make_demo(argv[0], dst)
    for table in ORDER:
        print(f"{table:15} {counts[table]}")
    print(f"-> {dst} ({os.path.getsize(dst) / 1e6:.2f} MB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
