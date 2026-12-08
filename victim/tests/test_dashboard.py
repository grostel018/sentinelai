import json
import os
import sys
import threading
import unittest
import urllib.request
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
import dashboard
import db
from detector import Incident
from events import Event, SSH, SSH_AUTH_FAIL
from http.server import ThreadingHTTPServer

T0 = datetime(2026, 10, 17, 12, tzinfo=timezone.utc)
NOW = T0.timestamp() + 5


def seed(path):
    conn = db.connect(path)
    conn.execute("INSERT INTO events (ts, ts_epoch, source, event_type, src_ip, user, raw)"
                 " VALUES (?,?,?,?,?,?,?)", (T0.isoformat(), T0.timestamp(), SSH, SSH_AUTH_FAIL,
                 "192.168.56.20", "<img src=x>", "raw"))
    inc = Incident("ssh_bruteforce", "192.168.56.20", T0, T0, 3, "high", ("T1110.001",), "3 fails", ("x",))
    iid = db.insert_incident(conn, inc)
    db.set_triage(conn, iid, {"summary": "brute force", "urgency": "high",
                              "recommended_action": "block_temporarily", "source": "cache", "model": "m"})
    db.insert_action(conn, iid, {"ip": "192.168.56.20", "decision": "block", "ttl": 300, "ok": True,
                                 "reason": "r", "detail": None}, NOW - 10)
    db.insert_action(conn, None, {"ip": "198.51.100.9", "decision": "block", "ttl": 5, "ok": True,
                                  "reason": "r", "detail": None}, NOW - 10)   # already expired
    conn.commit()
    conn.close()


class StateTest(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(self.enter(), "d.db")
        seed(self.path)
        self.conn = dashboard.open_ro(self.path)

    def enter(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        return self.tmp.name

    def tearDown(self):
        self.conn.close()

    def test_state_shape(self):
        s = dashboard.state(self.conn, NOW)
        self.assertEqual(s["totals"]["events"], 1)
        self.assertEqual(len(s["incidents"]), 1)
        self.assertEqual(s["incidents"][0]["attack_ids"], ["T1110.001"])
        self.assertEqual(s["incidents"][0]["triage"]["source"], "cache")

    def test_only_unexpired_blocks_are_active(self):
        s = dashboard.state(self.conn, NOW)
        self.assertEqual([b["ip"] for b in s["blocked"]], ["192.168.56.20"])
        self.assertEqual(s["blocked"][0]["remaining"], 290)

    def test_dashboard_cannot_write(self):
        with self.assertRaises(Exception):
            self.conn.execute("INSERT INTO events (ts, ts_epoch, source, event_type) VALUES ('x',0,'s','t')")


class HttpTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        path = os.path.join(self.tmp.name, "d.db")
        seed(path)
        dashboard.Handler.db_path = path
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_port}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def get(self, path):
        with urllib.request.urlopen(self.base + path, timeout=5) as r:
            return r.status, r.read().decode()

    def test_index_served(self):
        status, body = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn("Skynet", body)
        self.assertIn("textContent", body)   # evidence is escaped in the browser, not with innerHTML

    def test_api_state_json(self):
        status, body = self.get("/api/state")
        data = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(data["totals"]["events"], 1)

    def test_unknown_path_404(self):
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.get("/secret")
        self.assertEqual(cm.exception.code, 404)

    def test_missing_db_returns_503_not_crash(self):
        dashboard.Handler.db_path = os.path.join(self.tmp.name, "nope.db")
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.get("/api/state")
        self.assertEqual(cm.exception.code, 503)


class SessionsHttpTest(unittest.TestCase):
    """Block 7: session endpoints, the Skynet page, read-only."""

    def setUp(self):
        import tempfile
        sys.path.insert(0, HERE)
        from operator_fixture import seed_operator
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "op.db")
        seed_operator(self.path)
        dashboard.Handler.db_path = self.path
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_port}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def get(self, path):
        with urllib.request.urlopen(self.base + path, timeout=5) as r:
            return r.status, r.read().decode()

    def code(self, path, method="GET"):
        req = urllib.request.Request(self.base + path, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def test_api_sessions_and_detail(self):
        status, body = self.get("/api/sessions")
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(body)), 5)
        status, body = self.get("/api/session/1")
        d = json.loads(body)
        self.assertEqual(d["n"], 1)
        self.assertEqual(len(d["commands"]), 8)
        self.assertTrue(d["beliefs"])
        self.assertEqual(self.code("/api/session/999"), 404)
        self.assertEqual(self.code("/api/session/abc"), 400)
        self.assertEqual(self.code("/api/session/0"), 400)

    def test_page_title_and_tabs(self):
        status, body = self.get("/")
        self.assertIn("<title>Skynet</title>", body)
        for ident in ("tab-overview", "tab-sessions", "tab-results", 'id="ask"'):
            self.assertIn(ident, body)

    def test_session_text_never_in_innerhtml(self):
        import re
        with open(os.path.join(HERE, "..", "dashboard_page.html"), encoding="utf-8") as f:
            page = f.read()
        uses = len(re.findall(r"innerHTML", page))
        literal = len(re.findall(r"innerHTML\s*=\s*['\"`]", page))
        self.assertEqual(uses, literal)

    def test_get_only_and_read_only(self):
        before = os.path.getmtime(self.path)
        for p in ("/", "/api/state", "/api/sessions", "/api/session/1", "/api/session/4"):
            self.assertEqual(self.code(p), 200, p)
        self.assertEqual(self.code("/api/sessions", "PUT"), 501)
        self.assertEqual(os.path.getmtime(self.path), before)


if __name__ == "__main__":
    unittest.main()


class AskEndpointTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        path = os.path.join(self.tmp.name, "d.db")
        seed(path)
        dashboard.Handler.db_path = path
        dashboard.Handler.llm_config = {"backend": "ollama", "ollama_host": "http://127.0.0.1:9",
                                        "timeout_seconds": 1}  # unreachable -> fallback
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_port}"

    def tearDown(self):
        self.srv.shutdown(); self.srv.server_close()

    def post(self, obj):
        import urllib.request
        req = urllib.request.Request(self.base + "/api/ask", data=json.dumps(obj).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())

    def test_ask_returns_answer_via_fallback(self):
        status, data = self.post({"question": "who is the top attacker?"})
        self.assertEqual(status, 200)
        self.assertEqual(data["source"], "fallback")
        self.assertIn("192.168.56.20", data["answer"])

    def test_empty_question_rejected(self):
        import urllib.error
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.post({"question": "   "})
        self.assertEqual(cm.exception.code, 400)

    def test_ask_is_read_only(self):
        # The assistant uses a read-only connection, so the DB is never modified by asking.
        def count():
            c = db.connect(dashboard.Handler.db_path)
            try:
                return c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            finally:
                c.close()
        before = count()
        self.post({"question": "status?"})
        self.assertEqual(before, count())
