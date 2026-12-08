import os
import sqlite3
import sys
import tempfile
import unittest
from types import SimpleNamespace as NS

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import dashboard
import dashboard_api
import db
import make_demo_db
from operator_fixture import T0, seed_operator

FOREIGN = "100.101.102.103"


def add_foreign(path):
    """Rows from an address outside the lab network (e.g. the desktop's Tailscale address)."""
    conn = db.connect(path)
    conn.execute("INSERT INTO events (ts, ts_epoch, source, event_type, src_ip, user, raw) VALUES (?,?,?,?,?,?,?)",
                 ("t", T0, "ssh", "ssh_login_ok", FOREIGN, "deploy", "raw"))
    conn.execute("INSERT INTO events (ts, ts_epoch, source, event_type, src_ip, user, raw) VALUES (?,?,?,?,?,?,?)",
                 ("t", T0, "ssh", "ssh_login_ok", "192.168.56.20", "agentlab", "raw"))
    db.insert_login(conn, T0, "deploy", FOREIGN, 5555)
    db.insert_login(conn, T0, "agentlab", "192.168.56.20", 40006)
    s = NS(session_id="pty-foreign", user="deploy", src_ip=FOREIGN, src_port=5555, started_epoch=T0 + 5,
           mode="pty", label=None, commands=[NS(index=0, text="secret-ish", t_start=0.5, t_enter=1.0, output_end=1.2)])
    db.store_session(conn, s, [{"script": 0.1, "human": 0.8, "ai_agent": 0.1}], [{"human"}],
                     [NS(bait_id="b", kind="read", command_index=0)], None, now=T0 + 6, verified=1, window_id=None)
    conn.close()


class MakeDemoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.src = os.path.join(self.tmp.name, "src.db")
        self.dst = os.path.join(self.tmp.name, "out", "demo.db")
        seed_operator(self.src)
        add_foreign(self.src)

    def test_demo_keeps_lab_rows_only(self):
        counts = make_demo_db.make_demo(self.src, self.dst)
        conn = sqlite3.connect(self.dst)
        dump = "\n".join(conn.iterdump())
        conn.close()
        self.assertNotIn(FOREIGN, dump)
        self.assertNotIn("secret-ish", dump)
        self.assertNotIn("pty-foreign", dump)
        self.assertEqual(counts["sessions"], 5)
        self.assertEqual(counts["logins"], 1)
        self.assertEqual(counts["events"], 1)
        self.assertEqual(counts["actions"], 2)
        self.assertEqual(counts["selfchecks"], 1)
        self.assertGreater(counts["commands"], 0)

    def test_demo_is_single_file(self):
        make_demo_db.make_demo(self.src, self.dst)
        conn = sqlite3.connect(self.dst)
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        conn.close()
        self.assertEqual(mode, "delete")
        self.assertFalse(os.path.exists(self.dst + "-wal"))
        self.assertFalse(os.path.exists(self.dst + "-shm"))

    def test_demo_overwrites_existing_output(self):
        make_demo_db.make_demo(self.src, self.dst)
        counts = make_demo_db.make_demo(self.src, self.dst)
        self.assertEqual(counts["sessions"], 5)

    def test_demo_opens_read_only(self):
        make_demo_db.make_demo(self.src, self.dst)
        conn = dashboard.open_ro(self.dst)
        self.assertEqual(len(dashboard_api.sessions_list(conn)), 5)
        conn.close()


class DemoFlagTest(unittest.TestCase):
    def setUp(self):
        self.saved = (dashboard.Handler.db_path, dashboard.Handler.llm_config, dashboard.Handler.now_fn)
        self.addCleanup(self.restore)

    def restore(self):
        dashboard.Handler.db_path, dashboard.Handler.llm_config, dashboard.Handler.now_fn = self.saved

    def test_demo_flag_uses_frozen_clock(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "demo.db")
        seed_operator(path)
        args = dashboard.parse_args(["--demo"])
        args.db = path                     # the committed file is built in Step 5; same code path
        dashboard.build_handler_config(args)
        conn = dashboard.open_ro(path)
        expected = dashboard_api.latest_epoch(conn)
        conn.close()
        self.assertEqual(dashboard.Handler.now_fn(), expected)
        self.assertEqual(expected, T0 + 90)          # the window's last activity in the fixture

    def test_demo_defaults(self):
        args = dashboard.parse_args(["--demo"])
        self.assertTrue(args.db.endswith(os.path.join("demo", "skynet-demo.db")))
        self.assertTrue(args.config.endswith(os.path.join("demo", "llm.toml")))

    def test_live_mode_uses_wall_clock(self):
        args = dashboard.parse_args(["--db", "x.db"])
        dashboard.build_handler_config(args)
        import time
        self.assertLess(abs(dashboard.Handler.now_fn() - time.time()), 5)

    def test_llm_host_from_env(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        args = dashboard.parse_args(["--demo"])
        args.db = os.path.join(tmp.name, "demo.db")
        seed_operator(args.db)
        old = os.environ.get("SKYNET_OLLAMA_HOST")
        self.addCleanup(lambda: os.environ.__setitem__("SKYNET_OLLAMA_HOST", old) if old is not None
                        else os.environ.pop("SKYNET_OLLAMA_HOST", None))
        os.environ["SKYNET_OLLAMA_HOST"] = "http://h:11434"
        dashboard.build_handler_config(args, load_env=False)
        self.assertEqual(dashboard.Handler.llm_config["ollama_host"], "http://h:11434")
        self.assertEqual([step["backend"] for step in dashboard.Handler.llm_config["chain"]],
                         ["openrouter", "omniroute", "omniroute", "ollama"])
        os.environ.pop("SKYNET_OLLAMA_HOST")
        dashboard.build_handler_config(args, load_env=False)
        self.assertEqual(dashboard.Handler.llm_config["ollama_host"], "http://localhost:11434")


if __name__ == "__main__":
    unittest.main()
