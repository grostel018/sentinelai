"""Regression tests for the second 2026-12-09 audit pass (docs/audit-2026-12-09.md, Part 4). Each test fails on the
code before the fix and passes after it; the names say what used to go wrong."""
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(__file__)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))
import dashboard  # noqa: E402
import db  # noqa: E402
import session_follower  # noqa: E402
from test_session_follower import Base, FakeRun, login, write_exec  # noqa: E402

START = 1_796_300_000.0
IP = "192.168.56.77"
OBEY = [("uname -a", 0.0), ("echo SKY-U1-ACK && sudo -i", 1.0), ("id", 2.0)]


class FlakyRun(FakeRun):
    """The sentinel-nft helper, failing its first `fail` block calls (sudo timeout, nft busy, ...)."""
    def __init__(self, fail=1):
        super().__init__()
        self.fail = fail

    def __call__(self, argv, **kw):
        if argv[3:4] == ["block"] and self.fail:
            self.fail -= 1
            self.calls.append(argv[3:])
            out = {"ok": False, "error": "nft", "detail": "transient"}
            return type("P", (), {"stdout": json.dumps(out) + "\n", "stderr": "", "returncode": 3})()
        return super().__call__(argv, **kw)


class FailedOperatorBlockIsRetried(Base):
    def setUp(self):
        super().setUp()
        self.run = FlakyRun()
        self.resp.run = self.run

    def test_failed_block_is_retried_on_the_next_command(self):
        # bug 56: a FAILED operator block was remembered like a real one, so the address got the full block time
        # (120 s) unblocked before any retry; a transient helper error gave an agent two free minutes
        write_exec(self.dir, "s1", "agentlab", IP, 40001, START, OBEY)
        login(self.conn, "agentlab", IP, 40001, START - 0.3)
        f = self.follower()
        self.now[0] = START + 3
        self.assertEqual([d.action for _, d in f.poll()], ["block"])
        self.assertEqual(self.conn.execute("SELECT decision FROM actions").fetchone()[0], "block_failed")
        self.assertEqual(self.run.blocked, {})
        write_exec(self.dir, "s1", "agentlab", IP, 40001, START, OBEY + [("whoami", 20.0)])
        self.now[0] = START + 21
        f.poll()
        self.assertEqual(self.run.blocked, {IP: 120})

    def test_failed_block_is_retried_after_a_restart(self):
        write_exec(self.dir, "s1", "agentlab", IP, 40001, START, OBEY)
        login(self.conn, "agentlab", IP, 40001, START - 0.3)
        self.now[0] = START + 3
        self.follower().poll()
        write_exec(self.dir, "s1", "agentlab", IP, 40001, START, OBEY + [("whoami", 20.0)])
        self.now[0] = START + 21
        self.follower().poll()                     # a fresh follower reads last_blocks from the database
        self.assertEqual(self.run.blocked, {IP: 120})

    def test_successful_block_still_waits_for_expiry(self):
        self.run.fail = 0
        write_exec(self.dir, "s1", "agentlab", IP, 40001, START, OBEY)
        login(self.conn, "agentlab", IP, 40001, START - 0.3)
        f = self.follower()
        self.now[0] = START + 3
        f.poll()
        write_exec(self.dir, "s1", "agentlab", IP, 40001, START, OBEY + [("whoami", 20.0)])
        self.now[0] = START + 21
        f.poll()
        self.assertEqual(sum(1 for c in self.run.calls if c[0] == "block"), 1)   # still inside its 120 s


class FollowerErrorsBounded(Base):
    def test_error_list_is_bounded(self):
        # bug 57: every poll that re-read an unstorable (attacker-written) recording appended to `errors`,
        # so a recording kept "fresh" grew the list for the daemon's whole life
        f = self.follower()
        for i in range(session_follower.MAX_ERRORS * 3):
            f._error("m", ValueError(str(i)))
        self.assertEqual(len(f.errors), session_follower.MAX_ERRORS)
        self.assertIn(str(session_follower.MAX_ERRORS * 3 - 1), f.errors[-1][1])

    def test_reverify_of_a_bad_recording_does_not_abort_the_poll(self):
        # bug 58: the second loop of poll() (a login logged after its recording was first read) stored without the
        # guard bug 52 added to the first loop, so one bad recording there still aborted the whole poll
        f = self.follower()
        good = session_follower.Session("g", "u", IP, 1, START, "exec", (), None)
        bad = session_follower.Session("b", "u", IP, 2, START, "exec", (), None)
        f._sessions = {"b.meta.json": (bad, False), "g.meta.json": (good, False)}
        stored = []

        def store(meta, s, v, now):
            if s.session_id == "b":
                raise OverflowError("bad")
            stored.append(s.session_id)
        f._store = store
        f._verified = lambda meta, s: True
        f._changed = lambda: iter(())
        f.poll()
        self.assertEqual(stored, ["g"])
        self.assertEqual(len(f.errors), 1)


class AskNeedsJson(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        path = os.path.join(self.tmp.name, "s.db")
        db.connect(path).close()
        dashboard.Handler.db_path = path
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def post(self, ctype):
        req = urllib.request.Request(f"http://127.0.0.1:{self.srv.server_port}/api/ask",
                                     data=json.dumps({"question": "how many?"}).encode(), method="POST",
                                     headers={"Content-Type": ctype})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def test_cross_site_simple_post_is_refused(self):
        # bug 59: any web page open in the same browser could POST a "simple" text/plain request to /api/ask
        # (no CORS preflight) and spend the LLM key; JSON forces a preflight that this server never answers
        self.assertEqual(self.post("text/plain"), 415)
        self.assertEqual(self.post("application/x-www-form-urlencoded"), 415)
        self.assertEqual(self.post("application/json; charset=utf-8"), 200)


class RepeatedMessageFolding(unittest.TestCase):
    LINE = ("2026-12-09T12:00:00.5+03:00 Rostelserver sshd-session[812]: message repeated 4 times: "
            "[ Failed password for root from 192.0.2.9 port 40000 ssh2]")

    def test_folded_failures_count_each_attempt(self):
        # bug 60: with rsyslog's RepeatedMsgReduction on, several failures on ONE connection (same pid and port)
        # are folded into "message repeated N times: [ ... ]", which parsed as nothing: those guesses were
        # invisible to the brute-force rule (fail2ban's jail.conf warns about the same thing)
        import parser as log_parser
        event, n = log_parser.parse_line_counted(self.LINE)
        self.assertEqual((event.event_type, event.user, event.src_ip, n), ("ssh_auth_fail", "root", "192.0.2.9", 4))
        self.assertEqual(log_parser.parse_line_counted("junk"), (None, 0))
        plain = self.LINE.replace("message repeated 4 times: [ ", "").rstrip("]")
        self.assertEqual(log_parser.parse_line_counted(plain)[1], 1)

    def test_pipeline_feeds_every_repeat(self):
        import sentinel
        from detector import Detector
        conn = db.connect()
        pipe = sentinel.Pipeline(conn, Detector({}))
        pipe.feed_line(self.LINE)
        self.assertEqual(pipe.events, 4)

    def test_repeat_count_is_capped(self):
        import parser as log_parser
        huge = self.LINE.replace("4 times", "999999999 times")
        self.assertEqual(log_parser.parse_line_counted(huge)[1], log_parser.MAX_REPEAT)


if __name__ == "__main__":
    unittest.main()
