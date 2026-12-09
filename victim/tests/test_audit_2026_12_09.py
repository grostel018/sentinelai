"""Regression tests for the 2026-12-09 bug audit (docs/audit-2026-12-09.md). One test per fixed bug where the bug
can be reproduced off the VM; each name says what used to go wrong."""
import io
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
import dashboard  # noqa: E402
import dashboard_api  # noqa: E402
import db  # noqa: E402
import detector as detector_mod  # noqa: E402
import envload  # noqa: E402
import llm  # noqa: E402
import sentinel  # noqa: E402
from detector import Detector  # noqa: E402
from events import Event, SSH, SSH_AUTH_FAIL, SSH_LOGIN_OK  # noqa: E402
from parser import parse_line  # noqa: E402
from reconcile import expected_blocks, reconcile  # noqa: E402
from responder import Responder  # noqa: E402
from tailer import Tailer  # noqa: E402

NOW = 1_000_000.0
T0 = datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)


class FakeFirewall(Responder):
    def __init__(self, live=None, cfg=None, ok=True):
        super().__init__(cfg, clock=lambda: NOW)
        self.live, self.ok, self.calls = dict(live or {}), ok, []

    def setup(self):
        return {"ok": True}

    def blocked(self):
        return [{"ip": ip, "expires_in": left, "ttl": left} for ip, left in self.live.items()]

    def block(self, ip, ttl):
        self.calls.append((ip, ttl))
        if self.ok:
            self.live[ip] = ttl
        return {"ok": self.ok, "detail": None if self.ok else "nft: error"}


def add_action(conn, ip, at, ttl, decision="block", detail=None, reason="r"):
    db.insert_action(conn, None, {"ip": ip, "decision": decision, "ttl": ttl, "ok": True,
                                  "reason": reason, "detail": detail}, at)


class ResponderAndReconcile(unittest.TestCase):
    def test_failed_block_is_not_remembered(self):
        r = FakeFirewall(ok=False)
        self.assertEqual(r.respond_operator("192.0.2.9", 300, "x")["decision"], "block_failed")
        r.ok = True
        self.assertEqual(r.respond_operator("192.0.2.9", 300, "x")["decision"], "block")   # was "already blocked"

    def test_dry_run_blocks_are_not_restored(self):
        conn = db.connect()
        add_action(conn, "192.0.2.20", NOW - 10, 300, detail="dry run: firewall not changed")
        self.assertEqual(expected_blocks(conn), {})
        r = FakeFirewall()
        self.assertEqual(reconcile(conn, r, NOW)["restored"], [])
        self.assertEqual(r.calls, [])

    def test_restart_does_not_shorten_a_surviving_block(self):
        conn = db.connect()
        r = FakeFirewall(live={"192.0.2.7": 3000})
        reconcile(conn, r, NOW)
        self.assertEqual(r.respond_operator("192.0.2.7", 120, "short AI block")["decision"], "none")
        self.assertEqual(r.calls, [])                          # the 3000 s block was not reset to 120 s


class FollowLoop(unittest.TestCase):
    class Stop(Exception):
        pass

    def test_missing_log_is_waited_for_and_tick_errors_are_survived(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "auth.log")
            lines, ticks, log = [], [], io.StringIO()

            class Pipe:
                def feed_line(self, line):
                    lines.append(line)
                    raise FollowLoop.Stop

            def tick():
                ticks.append(1)
                if len(ticks) == 1:
                    raise RuntimeError("bad recording")
                if len(ticks) == 2:
                    with open(path, "w", encoding="utf-8") as f:
                        f.write("hello\n")

            with self.assertRaises(FollowLoop.Stop):
                sentinel.follow([path], Pipe(), poll=0.01, tick=tick, tick_every=0.0, log=log)
            self.assertEqual(lines, ["hello"])
            self.assertIn("session follower error", log.getvalue())
            self.assertIn("does not exist yet", log.getvalue())


class TailerRotation(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Windows cannot rename a file that is open")
    def test_lines_written_to_the_old_file_after_rotation_are_kept(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "auth.log")
            with open(path, "w", encoding="utf-8") as f:
                f.write("one\n")
            t = Tailer(path, from_start=True, poll=0.01)
            try:
                self.assertEqual(t.read_available(), ["one"])
                old = open(path, "a", encoding="utf-8")          # the writer still holds the old file
                os.rename(path, path + ".1")
                with open(path, "w", encoding="utf-8") as f:
                    f.write("new\n")
                old.write("late\n")
                old.close()
                got = []
                for _ in range(5):
                    got += t.read_available()
                self.assertIn("late", got)
                self.assertIn("new", got)
            finally:
                t.close()


class DetectorFixes(unittest.TestCase):
    def test_quiet_addresses_are_forgotten(self):
        d = Detector()
        for i in range(detector_mod._PURGE_EVERY * 2):
            d.feed(Event(ts=T0 + timedelta(seconds=10 * i), source=SSH, event_type=SSH_AUTH_FAIL,
                         src_ip=f"10.{i // 65536 % 256}.{i // 256 % 256}.{i % 256}", user="u", raw="x"))
        self.assertLess(len(d._seen), detector_mod._PURGE_EVERY)


class ParserFixes(unittest.TestCase):
    PFX = "2026-12-09T12:00:00.000000+03:00 victim sshd-session[99]: "

    def test_keyboard_interactive_failure(self):
        e = parse_line(self.PFX + "Failed keyboard-interactive/pam for root from 192.0.2.4 port 5 ssh2")
        self.assertEqual((e.event_type, e.src_ip), (SSH_AUTH_FAIL, "192.0.2.4"))

    def test_keyboard_interactive_login(self):
        e = parse_line(self.PFX + "Accepted keyboard-interactive/pam for bob from 192.0.2.4 port 5 ssh2")
        self.assertEqual((e.event_type, e.user), (SSH_LOGIN_OK, "bob"))


class WhitelistFix(unittest.TestCase):
    def test_bad_entry_is_a_clean_refusal(self):
        import sentinel_nft
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "wl")
            with open(p, "w", encoding="utf-8") as f:
                f.write("192.168.56.1\nnot-an-ip\n")
            with self.assertRaises(sentinel_nft.Refused):
                sentinel_nft.load_whitelist(p)


class DashboardFixes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "dir #1", "s.db")      # URI-special characters in the path
        os.makedirs(os.path.dirname(self.path))
        conn = db.connect(self.path)
        add_action(conn, "192.0.2.1", NOW - 10, 600, reason="rule")
        for i in range(60):                                             # a burst that pushed it out of the last 50
            add_action(conn, f"192.0.2.{100 + i}", NOW - 5, 0, decision="review")
        add_action(conn, "192.0.2.2", NOW - 10, 600, detail="dry run: firewall not changed")
        if "window_id" not in {r[1] for r in conn.execute("PRAGMA table_info(actions)")}:
            conn.execute("ALTER TABLE actions ADD COLUMN window_id TEXT")
        add_action(conn, "192.0.2.3", NOW - 10, 600, reason="operator model")
        conn.execute("UPDATE actions SET window_id = 'w1' WHERE ip = '192.0.2.3'")
        conn.commit()
        conn.close()

    def test_open_ro_handles_special_characters(self):
        conn = dashboard.open_ro(self.path)
        try:
            self.assertGreater(conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0], 0)
        finally:
            conn.close()

    def test_active_blocks(self):
        conn = dashboard.open_ro(self.path)
        try:
            s = dashboard.state(conn, NOW)
        finally:
            conn.close()
        ips = {b["ip"] for b in s["blocked"]}
        self.assertIn("192.0.2.1", ips)          # older than the newest 50 actions, still active
        self.assertNotIn("192.0.2.2", ips)       # dry run: never on the firewall
        self.assertEqual(s["totals"]["ai_blocked"], 1)   # the operator-model block counts as AI

    def test_huge_session_number_is_not_an_error(self):
        conn = sqlite3.connect(self.path)
        try:
            self.assertIsNone(dashboard_api.session_id_for(conn, 10 ** 30))
        finally:
            conn.close()


class DashboardPost(unittest.TestCase):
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

    def post(self, body):
        req = urllib.request.Request(f"http://127.0.0.1:{self.srv.server_port}/api/ask", data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def test_non_object_body_is_400(self):
        self.assertEqual(self.post(b"[1, 2]"), 400)

    def test_oversized_body_is_413(self):
        self.assertEqual(self.post(b"x" * (dashboard.MAX_BODY + 1)), 413)


class LlmFixes(unittest.TestCase):
    def test_host_without_scheme(self):
        self.assertEqual(llm._with_scheme("100.64.0.5:11434"), "http://100.64.0.5:11434")
        self.assertEqual(llm._with_scheme("https://x"), "https://x")

    def test_chain_entry_without_backend_is_skipped(self):
        cfg = {**llm.DEFAULTS, "chain": [{"model": "m"}, "ollama"]}
        self.assertEqual([n for n, _ in llm._steps(cfg)], ["ollama"])

    def test_bad_port_is_unavailable_not_valueerror(self):
        llm.reset_down()
        cfg = {"ollama_host": "http://localhost:99999", "chain": ["ollama"]}
        with self.assertRaises(llm.LLMUnavailable):
            llm.generate("hi", cfg)

    def test_triage_keeps_the_chain(self):
        import triage
        seen = {}
        orig = llm.generate_with_source

        def fake(prompt, cfg, fmt=None):
            seen.update(cfg)
            raise llm.LLMUnavailable("no")
        llm.generate_with_source = fake
        try:
            triage.Triager({"chain": ["omniroute"], "fallback_to_ollama": False})._generate("p")
        except llm.LLMUnavailable:
            pass
        finally:
            llm.generate_with_source = orig
        self.assertEqual(seen.get("chain"), ["omniroute"])
        self.assertIs(seen.get("fallback_to_ollama"), False)


class EnvloadFix(unittest.TestCase):
    def test_export_prefix_and_inline_comment(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, ".env")
            with open(p, "w", encoding="utf-8") as f:
                f.write("export AUDIT_A=1\nAUDIT_B=two # note\nAUDIT_C='x # y'\n")
            for k in ("AUDIT_A", "AUDIT_B", "AUDIT_C"):
                os.environ.pop(k, None)
                self.addCleanup(os.environ.pop, k, None)
            envload.load_env(p)
            self.assertEqual((os.environ.get("AUDIT_A"), os.environ.get("AUDIT_B"), os.environ.get("AUDIT_C")),
                             ("1", "two", "x # y"))


class OfflineToolFixes(unittest.TestCase):
    def test_make_demo_refuses_src_equal_dst(self):
        import make_demo_db
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.db")
            db.connect(p).close()
            with self.assertRaises(ValueError):
                make_demo_db.make_demo(p, p)
            self.assertTrue(os.path.exists(p))                  # the source was deleted before the fix

    def test_bait_missing_dirs(self):
        import bait
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "a", "b")
            self.assertEqual(bait._missing_dirs(target), [os.path.join(d, "a"), target])
            self.assertEqual(bait._missing_dirs(d), [])

    def test_ledger_show_with_null_user(self):
        sys.path.insert(0, os.path.join(HERE, "..", "..", "attacker"))
        import ledger
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "l.jsonl")
            ledger.append(p, "script", "t", None, 1.0, 2.0)
            out = io.StringIO()
            old, sys.stdout = sys.stdout, out
            try:
                ledger.main(["show", "--path", p])
            finally:
                sys.stdout = old
            self.assertIn(" - ", out.getvalue())


class SecondPass(unittest.TestCase):
    """Bugs 51-55, found in the second audit pass."""

    def test_attacker_label_is_sanitized(self):
        import sessions
        # meta.json is written by the recorded user; a label that is not a known class (here a dict) used to
        # reach Session.label and crash db.store_session, aborting the follower's whole poll (bug 51)
        s = sessions._session({"session_id": "x", "label": {"evil": 1}}, "pty", [])
        self.assertIsNone(s.label)
        s = sessions._session({"session_id": "x", "label": "script"}, "pty", [])
        self.assertEqual(s.label, "script")

    def test_one_bad_recording_does_not_abort_the_poll(self):
        import session_follower
        from response_policy import Decision
        good = session_follower.Session("g", "u", "192.0.2.1", 2222, NOW, "pty", (), None)
        bad = session_follower.Session("b", "u", "192.0.2.2", 10 ** 30, NOW, "pty", (), None)  # src_port > INT64
        recs = {"g.meta.json": good, "b.meta.json": bad}

        class F(session_follower.SessionFollower):
            def __init__(self):
                self.conn = db.connect()
                self._sessions, self._wid, self._tl, self._acted = {}, {}, {}, {}
                self._pending, self._expiry, self.errors = [], [], []
                self.clock = lambda: NOW
                self.gap_s, self.act_window_s = 600.0, 600.0

            def _changed(self):
                return iter(["g.meta.json", "b.meta.json"])         # good first, then the one that breaks

            def _verified(self, meta, s):
                return True

            def _assess(self, s, is_verified=True, key=None):
                return [], [{"script": 0.0, "human": 1.0, "ai_agent": 0.0}], [0.0], [frozenset({"human"})], \
                    Decision("watch", 0, ())
        orig = session_follower.load_recording
        session_follower.load_recording = lambda meta: recs[meta]
        try:
            f = F()
            f.poll()                                                # must not raise
        finally:
            session_follower.load_recording = orig
        self.assertEqual(f.conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 1)  # good one survived
        self.assertEqual(len(f.errors), 1)                          # bad one recorded, not fatal

    def test_events_have_a_timestamp_index(self):
        conn = db.connect()
        idx = {r[1] for r in conn.execute("PRAGMA index_list(events)")}
        self.assertIn("idx_events_ts", idx)

    def _tmpdir(self):
        import shutil
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)   # a daemon worker may still hold the db on Windows
        return d

    def test_wal_uses_normal_sync(self):
        conn = db.connect(os.path.join(self._tmpdir(), "x.db"))
        self.addCleanup(conn.close)
        self.assertEqual(conn.execute("PRAGMA synchronous").fetchone()[0], 1)   # 1 = NORMAL

    def test_triage_runs_off_the_pipeline_thread(self):
        path = os.path.join(self._tmpdir(), "s.db")
        conn = db.connect(path)
        self.addCleanup(conn.close)
        inc = type("I", (), {"src_ip": "192.0.2.5"})()
        cur = conn.execute("INSERT INTO incidents (kind, src_ip, severity, first_ts, last_ts, last_epoch,"
                           " count, summary, attack_ids, evidence) VALUES"
                           " ('ssh_bruteforce','192.0.2.5','high','t','t',0,3,'s','[]','[]')")
        conn.commit()
        iid = cur.lastrowid

        class FakeTriager:
            def triage(self, incident, record):
                return {"source": "template", "summary": "x"}
        worker = sentinel.TriageWorker(path, FakeTriager())
        worker.submit(inc, iid, {"decision": "block"})
        worker.queue.join()
        c2 = db.connect(path)
        self.addCleanup(c2.close)
        self.assertIsNotNone(c2.execute("SELECT llm_summary FROM incidents WHERE id = ?", (iid,)).fetchone()[0])


if __name__ == "__main__":
    unittest.main()
