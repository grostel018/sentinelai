"""
db.py — SQLite storage for events and incidents.

The database file is runtime data and is not committed (*.db is in .gitignore);
this schema is what lives in git. All values are passed as query parameters:
log text is attacker-controlled and must never be spliced into SQL.
"""

import json
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY,
    ts         TEXT NOT NULL,      -- ISO8601 with offset, as logged
    ts_epoch   REAL NOT NULL,      -- UTC seconds, for ordering and range queries
    source     TEXT NOT NULL,
    event_type TEXT NOT NULL,
    src_ip     TEXT,
    user       TEXT,
    host       TEXT,
    method     TEXT,
    path       TEXT,
    status     INTEGER,
    user_agent TEXT,
    raw        TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ip_ts ON events (src_ip, ts_epoch);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts_epoch);   -- dashboard: newest events, every poll

CREATE TABLE IF NOT EXISTS incidents (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,
    src_ip      TEXT NOT NULL,
    severity    TEXT NOT NULL,
    first_ts    TEXT NOT NULL,
    last_ts     TEXT NOT NULL,
    last_epoch  REAL NOT NULL,
    count       INTEGER NOT NULL,
    summary     TEXT NOT NULL,
    attack_ids  TEXT NOT NULL,     -- JSON list
    evidence    TEXT NOT NULL,     -- JSON list of raw log lines
    state       TEXT NOT NULL DEFAULT 'open',
    ml_score    REAL,              -- ML risk 0..1, filled by the ML scorer
    llm_summary TEXT,              -- explanation only, filled by the LLM triage
    ml_factors  TEXT               -- JSON list: features that made the ML flag this IP
);
CREATE INDEX IF NOT EXISTS idx_incidents_ip ON incidents (src_ip, last_epoch);

CREATE TABLE IF NOT EXISTS actions (
    id          INTEGER PRIMARY KEY,
    incident_id INTEGER REFERENCES incidents(id),
    at_epoch    REAL NOT NULL,     -- wall-clock time the action was taken
    ip          TEXT NOT NULL,
    decision    TEXT NOT NULL,     -- block | review | none | block_failed
    ttl         INTEGER NOT NULL,
    ok          INTEGER NOT NULL,
    reason      TEXT NOT NULL,
    detail      TEXT,
    session_id  TEXT,              -- operator-model actions: the SSH session that caused them (newest of the window)
    window_id   TEXT               -- Block 6: the per-IP window the decision was taken on (acted on once)
);

-- Operator model (Task 10): one row per recorded SSH session, its commands, the belief after each
-- command, bait hits, and the self-check of each block. Command text is attacker-controlled data.
CREATE TABLE IF NOT EXISTS sessions (
    session_id    TEXT PRIMARY KEY,
    user          TEXT,
    src_ip        TEXT,
    src_port      INTEGER,
    started_epoch REAL,
    mode          TEXT,
    label         TEXT,              -- ground truth when known (replays), else NULL
    action        TEXT,              -- latest policy decision: allow | watch | review | block
    reasons       TEXT,              -- JSON list
    cset          TEXT,              -- JSON list: latest candidate set
    updated_epoch REAL,
    verified      INTEGER,           -- Block 6: 1 = matches an sshd login (acted on via its window), 0 = never acted on
    window_id     TEXT               -- Block 6: the per-IP window this verified session belongs to
);
CREATE TABLE IF NOT EXISTS commands (
    session_id TEXT NOT NULL,
    idx        INTEGER NOT NULL,
    text       TEXT NOT NULL,
    t_start    REAL,                 -- seconds from session start
    t_enter    REAL,
    output_end REAL,
    PRIMARY KEY (session_id, idx)
);
CREATE TABLE IF NOT EXISTS beliefs (
    session_id TEXT NOT NULL,
    idx        INTEGER NOT NULL,     -- belief after command idx (one row at 0 for a session with no commands)
    script REAL, human REAL, ai_agent REAL,
    cset       TEXT,                 -- JSON list
    p_timing   REAL,                 -- Block 6: the timing key's P(automation) after command idx
    PRIMARY KEY (session_id, idx)
);
-- Block 6 (A4): sessions of one source IP within ip_window_gap_s of each other, merged and decided once.
CREATE TABLE IF NOT EXISTS ip_windows (
    window_id     TEXT PRIMARY KEY,
    src_ip        TEXT NOT NULL,
    start_epoch   REAL,
    end_epoch     REAL,              -- last activity
    n_sessions    INTEGER,
    n_commands    INTEGER,
    action        TEXT,
    reasons       TEXT,              -- JSON list
    cset          TEXT,              -- JSON list
    updated_epoch REAL
);
CREATE TABLE IF NOT EXISTS window_beliefs (
    window_id TEXT NOT NULL,
    idx       INTEGER NOT NULL,
    script REAL, human REAL, ai_agent REAL,
    p_timing  REAL,
    cset      TEXT,
    PRIMARY KEY (window_id, idx)
);
CREATE TABLE IF NOT EXISTS bait_hits (
    session_id    TEXT NOT NULL,
    bait_id       TEXT NOT NULL,
    kind          TEXT NOT NULL,
    command_index INTEGER
);
-- Block 6: sshd "Accepted ... for <user> from <ip> port <port>" lines. A session recording is acted on only
-- when it matches one of these (the recording files are writable by the recorded user; auth.log is not).
CREATE TABLE IF NOT EXISTS logins (
    id       INTEGER PRIMARY KEY,
    ts_epoch REAL NOT NULL,
    user     TEXT NOT NULL,
    src_ip   TEXT NOT NULL,
    src_port INTEGER NOT NULL,
    UNIQUE (ts_epoch, user, src_ip, src_port)
);
CREATE INDEX IF NOT EXISTS idx_logins_ip_port ON logins (src_ip, src_port);
-- Block 6 (I23): after an operator-model block expires, did the address come back?
CREATE TABLE IF NOT EXISTS block_effects (
    action_id             INTEGER PRIMARY KEY REFERENCES actions(id),
    ip                    TEXT NOT NULL,
    ttl                   INTEGER NOT NULL,
    blocked_at            REAL NOT NULL,
    checked_epoch         REAL NOT NULL,
    commands_during       INTEGER NOT NULL,
    events_after_expiry   INTEGER NOT NULL,
    commands_after_expiry INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS selfchecks (
    id         INTEGER PRIMARY KEY,
    action_id  INTEGER REFERENCES actions(id),
    at_epoch   REAL NOT NULL,
    ok         INTEGER NOT NULL,
    in_set     INTEGER NOT NULL,
    new_events INTEGER NOT NULL,
    detail     TEXT
);
"""


def connect(path=":memory:"):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    if path != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL")  # dashboard can read while the pipeline writes
        # every event is its own commit; with the default FULL each one waited for an fsync, so a hydra burst
        # left the pipeline seconds behind the attack. NORMAL is safe in WAL (a power cut can drop only the
        # newest commits, never corrupt the file) (audit 2026-12-09)
        conn.execute("PRAGMA synchronous = NORMAL")
    conn.executescript(SCHEMA)
    _migrate(conn)
    return conn


def _migrate(conn):
    # Databases created before ml_factors existed: add the column in place.
    cols = {r[1] for r in conn.execute("PRAGMA table_info(incidents)")}
    if "ml_factors" not in cols:
        conn.execute("ALTER TABLE incidents ADD COLUMN ml_factors TEXT")
        conn.commit()
    # Databases created before the operator model: actions gain the session that caused them.
    if "session_id" not in {r[1] for r in conn.execute("PRAGMA table_info(actions)")}:
        conn.execute("ALTER TABLE actions ADD COLUMN session_id TEXT")
        conn.commit()
    # Databases from before Block 6: verification, windows and the timing key.
    for table, col, typ in (("sessions", "verified", "INTEGER"), ("sessions", "window_id", "TEXT"),
                            ("actions", "window_id", "TEXT"), ("beliefs", "p_timing", "REAL")):
        if col not in {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")
            conn.commit()
    # Databases from before Block 3 (four classes): beliefs are recomputed by the follower, so the old table goes.
    if "owner" in {r[1] for r in conn.execute("PRAGMA table_info(beliefs)")}:
        conn.execute("DROP TABLE beliefs")
        conn.executescript(SCHEMA)
        conn.execute("UPDATE sessions SET label = NULL WHERE label = 'owner'")
        conn.commit()


def insert_event(conn, e):
    cur = conn.execute(
        "INSERT INTO events (ts, ts_epoch, source, event_type, src_ip, user, host, method, path,"
        " status, user_agent, raw) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (e.ts.isoformat(), e.ts.timestamp(), e.source, e.event_type, e.src_ip, e.user, e.host,
         e.method, e.path, e.status, e.user_agent, e.raw),
    )
    conn.commit()
    return cur.lastrowid


def insert_incident(conn, inc):
    cur = conn.execute(
        "INSERT INTO incidents (kind, src_ip, severity, first_ts, last_ts, last_epoch, count,"
        " summary, attack_ids, evidence, ml_factors) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (inc.kind, inc.src_ip, inc.severity, inc.first_ts.isoformat(), inc.last_ts.isoformat(),
         inc.last_ts.timestamp(), inc.count, inc.summary, json.dumps(list(inc.attack_ids)),
         json.dumps(list(inc.evidence)), json.dumps(list(inc.factors)) if inc.factors else None),
    )
    conn.commit()
    return cur.lastrowid


def list_incidents(conn, limit=100):
    rows = conn.execute("SELECT * FROM incidents ORDER BY last_epoch DESC, id DESC LIMIT ?", (limit,))
    out = []
    for r in rows:
        d = dict(r)
        d["attack_ids"] = json.loads(d["attack_ids"])
        d["evidence"] = json.loads(d["evidence"])
        d["ml_factors"] = json.loads(d["ml_factors"]) if d["ml_factors"] else []
        out.append(d)
    return out


def recent_events(conn, limit=100):
    return [dict(r) for r in conn.execute(
        "SELECT * FROM events ORDER BY ts_epoch DESC, id DESC LIMIT ?", (limit,))]


def count_events(conn):
    return conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]


def insert_action(conn, incident_id, record, at_epoch):
    cur = conn.execute(
        "INSERT INTO actions (incident_id, at_epoch, ip, decision, ttl, ok, reason, detail, session_id, window_id)"
        " VALUES (?,?,?,?,?,?,?,?,?,?)",
        (incident_id, at_epoch, record["ip"], record["decision"], record["ttl"], int(record["ok"]),
         record["reason"], record["detail"], record.get("session_id"), record.get("window_id")),
    )
    conn.commit()
    return cur.lastrowid


def list_actions(conn, limit=100):
    return [dict(r) for r in conn.execute("SELECT * FROM actions ORDER BY at_epoch DESC, id DESC LIMIT ?", (limit,))]


def set_triage(conn, incident_id, result):
    conn.execute("UPDATE incidents SET llm_summary = ? WHERE id = ?", (json.dumps(result), incident_id))
    conn.commit()


def set_ml_score(conn, incident_id, score):
    conn.execute("UPDATE incidents SET ml_score = ? WHERE id = ?", (score, incident_id))
    conn.commit()


def store_session(conn, s, beliefs, csets, hits, decision, now=None, verified=None, window_id=None, p_timing=None):
    """Replace everything stored for one session with its latest parse. beliefs[k] / csets[k] / p_timing[k] belong
    to step k of operator_model.belief_timeline. decision may be None (not decided yet)."""
    p_timing = list(p_timing) if p_timing is not None else [None] * len(beliefs)
    sid = s.session_id
    for table in ("commands", "beliefs", "bait_hits"):
        conn.execute(f"DELETE FROM {table} WHERE session_id = ?", (sid,))
    conn.execute(
        "INSERT OR REPLACE INTO sessions (session_id, user, src_ip, src_port, started_epoch, mode, label,"
        " action, reasons, cset, updated_epoch, verified, window_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (sid, s.user, s.src_ip, s.src_port, s.started_epoch, s.mode, s.label,
         decision.action if decision else None, json.dumps(list(decision.reasons)) if decision else None,
         json.dumps(sorted(csets[-1])) if csets else None, now,
         None if verified is None else int(verified), window_id))
    conn.executemany(
        "INSERT INTO commands (session_id, idx, text, t_start, t_enter, output_end) VALUES (?,?,?,?,?,?)",
        [(sid, c.index, c.text, c.t_start, c.t_enter, c.output_end) for c in s.commands])
    conn.executemany(
        "INSERT INTO beliefs (session_id, idx, script, human, ai_agent, cset, p_timing) VALUES (?,?,?,?,?,?,?)",
        [(sid, k, b["script"], b["human"], b["ai_agent"], json.dumps(sorted(cs)), pt)
         for k, (b, cs, pt) in enumerate(zip(beliefs, csets, p_timing))])
    conn.executemany("INSERT INTO bait_hits (session_id, bait_id, kind, command_index) VALUES (?,?,?,?)",
                     [(sid, h.bait_id, h.kind, h.command_index) for h in hits])
    conn.commit()


def store_window(conn, window_id, src_ip, start_epoch, end_epoch, n_sessions, n_commands, beliefs, csets, p_timing,
                 decision, now=None):
    """Replace what is stored for one per-IP window (Block 6, A4) with its latest merged assessment."""
    conn.execute("DELETE FROM window_beliefs WHERE window_id = ?", (window_id,))
    conn.execute(
        "INSERT OR REPLACE INTO ip_windows (window_id, src_ip, start_epoch, end_epoch, n_sessions, n_commands, action,"
        " reasons, cset, updated_epoch) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (window_id, src_ip, start_epoch, end_epoch, n_sessions, n_commands, decision.action,
         json.dumps(list(decision.reasons)), json.dumps(sorted(csets[-1])) if csets else None, now))
    conn.executemany(
        "INSERT INTO window_beliefs (window_id, idx, script, human, ai_agent, p_timing, cset) VALUES (?,?,?,?,?,?,?)",
        [(window_id, k, b["script"], b["human"], b["ai_agent"], pt, json.dumps(sorted(cs)))
         for k, (b, cs, pt) in enumerate(zip(beliefs, csets, p_timing))])
    conn.commit()


FAILED_BLOCK_RETRY_S = 10     # a block the helper refused is tried again this soon, not after the full block time


def last_blocks(conn):
    """ip -> (at_epoch, ttl) of the newest operator-model block attempt on it (block, block_failed or kept),
    so a restart knows which blocks still hold (Block 6 final review C1). A failed attempt holds nothing: it counts
    for FAILED_BLOCK_RETRY_S only (audit 2026-12-09 bug 56)."""
    out = {}
    for r in conn.execute("SELECT ip, at_epoch, ttl, decision FROM actions WHERE window_id IS NOT NULL"
                          " AND decision != 'review' ORDER BY at_epoch"):
        ttl = min(r["ttl"] or 0, FAILED_BLOCK_RETRY_S) if r["decision"] == "block_failed" else r["ttl"]
        out[r["ip"]] = (r["at_epoch"], ttl)
    return out


def delete_window(conn, window_id):
    """Drop a window superseded by a merge (its actions keep their window_id as history)."""
    conn.execute("DELETE FROM window_beliefs WHERE window_id = ?", (window_id,))
    conn.execute("DELETE FROM ip_windows WHERE window_id = ?", (window_id,))
    conn.commit()


def session_windows(conn):
    """session_id -> window_id as stored, so window ids stay stable across a restart (final review I1)."""
    return {r[0]: r[1] for r in conn.execute("SELECT session_id, window_id FROM sessions WHERE window_id IS NOT NULL")}


def window_actions(conn):
    """window_id -> set of action decisions already taken on it (survives a restart). Rows from before Block 6
    have no window_id and are keyed by their session_id."""
    out = {}
    for r in conn.execute("SELECT COALESCE(window_id, session_id) AS k, decision FROM actions"
                          " WHERE COALESCE(window_id, session_id) IS NOT NULL"):
        out.setdefault(r["k"], set()).add(r["decision"])
    return out


def session_actions(conn):
    """session_id -> set of action decisions already recorded for it (survives a restart)."""
    out = {}
    for r in conn.execute("SELECT session_id, decision FROM actions WHERE session_id IS NOT NULL"):
        out.setdefault(r["session_id"], set()).add(r["decision"])
    return out


def insert_login(conn, ts_epoch, user, ip, port):
    conn.execute("INSERT OR IGNORE INTO logins (ts_epoch, user, src_ip, src_port) VALUES (?,?,?,?)",
                 (ts_epoch, user, ip, port))
    conn.commit()


def find_login(conn, user, ip, port, started_epoch, before_s=5.0, after_s=3600.0):
    """The sshd login nearest to a recording's start with the same user, client IP and port, with
    login_ts - before_s <= started_epoch <= login_ts + after_s; None if there is none."""
    return conn.execute(
        "SELECT * FROM logins WHERE user = ? AND src_ip = ? AND src_port = ? AND ts_epoch >= ? AND ts_epoch <= ?"
        " ORDER BY ABS(ts_epoch - ?) LIMIT 1",
        (user, ip, port, started_epoch - after_s, started_epoch + before_s, started_epoch)).fetchone()


def insert_block_effect(conn, action_id, r, checked_epoch):
    """Store a selfcheck.ExpiryResult for one block (once per action)."""
    conn.execute(
        "INSERT OR REPLACE INTO block_effects (action_id, ip, ttl, blocked_at, checked_epoch, commands_during,"
        " events_after_expiry, commands_after_expiry) VALUES (?,?,?,?,?,?,?,?)",
        (action_id, r.ip, r.ttl, r.blocked_at, checked_epoch, r.commands_during, r.events_after_expiry,
         r.commands_after_expiry))
    conn.commit()


def insert_selfcheck(conn, action_id, result, at_epoch):
    cur = conn.execute(
        "INSERT INTO selfchecks (action_id, at_epoch, ok, in_set, new_events, detail) VALUES (?,?,?,?,?,?)",
        (action_id, at_epoch, int(result.ok), int(result.in_set), result.new_events, result.detail))
    conn.commit()
    return cur.lastrowid
