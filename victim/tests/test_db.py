import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
import db
from detector import Incident
from events import Event, SSH, SSH_AUTH_FAIL

TZ = timezone(timedelta(hours=3))
T0 = datetime(2026, 10, 10, 12, 0, 0, tzinfo=TZ)


def ev(raw="x", user="u"):
    return Event(ts=T0, source=SSH, event_type=SSH_AUTH_FAIL, src_ip="1.2.3.4", user=user, raw=raw)


def inc():
    return Incident(kind="ssh_bruteforce", src_ip="1.2.3.4", first_ts=T0, last_ts=T0 + timedelta(seconds=2),
                    count=3, severity="high", attack_ids=("T1110.001",), summary="s", evidence=("a", "b"))


class DbTest(unittest.TestCase):
    def test_event_roundtrip(self):
        conn = db.connect()
        db.insert_event(conn, ev(raw="the raw line"))
        row = db.recent_events(conn)[0]
        self.assertEqual((row["src_ip"], row["event_type"], row["raw"]), ("1.2.3.4", SSH_AUTH_FAIL, "the raw line"))
        self.assertEqual(row["ts"], T0.isoformat())
        self.assertEqual(row["ts_epoch"], T0.timestamp())

    def test_hostile_text_is_stored_not_executed(self):
        conn = db.connect()
        nasty = "'); DROP TABLE events;--"
        db.insert_event(conn, ev(raw=nasty, user=nasty))
        self.assertEqual(db.count_events(conn), 1)
        self.assertEqual(db.recent_events(conn)[0]["user"], nasty)

    def test_incident_roundtrip(self):
        conn = db.connect()
        db.insert_incident(conn, inc())
        row = db.list_incidents(conn)[0]
        self.assertEqual((row["kind"], row["count"], row["state"]), ("ssh_bruteforce", 3, "open"))
        self.assertEqual((row["attack_ids"], row["evidence"]), (["T1110.001"], ["a", "b"]))
        self.assertIsNone(row["ml_score"])
        self.assertIsNone(row["llm_summary"])

    def test_newest_incident_first(self):
        conn = db.connect()
        older = inc()
        newer = Incident(**{**older.__dict__, "last_ts": T0 + timedelta(hours=1)})
        db.insert_incident(conn, older)
        db.insert_incident(conn, newer)
        self.assertEqual(db.list_incidents(conn)[0]["last_ts"], newer.last_ts.isoformat())

    def test_old_beliefs_table_migrated(self):
        # a v1 sentinel.db (Block 3): beliefs had an owner column, a session may carry the label 'owner'
        import sqlite3
        from sessions import Command, Session
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "old.db")
            old = sqlite3.connect(path)
            old.executescript(db.SCHEMA.replace("script REAL, human REAL, ai_agent REAL",
                                                "owner REAL, script REAL, human REAL, ai_agent REAL"))
            old.execute("INSERT INTO sessions (session_id, label) VALUES ('s', 'owner')")
            old.commit()
            old.close()
            conn = db.connect(path)
            cols = {r[1] for r in conn.execute("PRAGMA table_info(beliefs)")}
            self.assertEqual(cols, {"session_id", "idx", "script", "human", "ai_agent", "cset", "p_timing"})  # Block 6
            self.assertIsNone(conn.execute("SELECT label FROM sessions WHERE session_id = 's'").fetchone()[0])
            s = Session(session_id="s2", user="u", src_ip="1.2.3.4", src_port=1, started_epoch=0.0, mode="exec",
                        commands=(Command(0, "id", 0.0, 0.0, 0.1, 0, 0),))
            db.store_session(conn, s, [{"script": 0.2, "human": 0.3, "ai_agent": 0.5}], [frozenset({"ai_agent"})],
                             [], None, now=1.0)
            self.assertEqual(conn.execute("SELECT human FROM beliefs WHERE session_id = 's2'").fetchone()[0], 0.3)
            conn.close()

    def test_file_database_persists_and_schema_is_idempotent(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.db")
            conn = db.connect(path)
            db.insert_event(conn, ev())
            conn.close()
            conn = db.connect(path)          # re-running the schema must not wipe data
            self.assertEqual(db.count_events(conn), 1)
            conn.close()


if __name__ == "__main__":
    unittest.main()
