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
    detail      TEXT
);
"""


def connect(path=":memory:"):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    if path != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL")  # dashboard can read while the pipeline writes
    conn.executescript(SCHEMA)
    _migrate(conn)
    return conn


def _migrate(conn):
    # Databases created before ml_factors existed: add the column in place.
    cols = {r[1] for r in conn.execute("PRAGMA table_info(incidents)")}
    if "ml_factors" not in cols:
        conn.execute("ALTER TABLE incidents ADD COLUMN ml_factors TEXT")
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
        "INSERT INTO actions (incident_id, at_epoch, ip, decision, ttl, ok, reason, detail)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (incident_id, at_epoch, record["ip"], record["decision"], record["ttl"], int(record["ok"]),
         record["reason"], record["detail"]),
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
