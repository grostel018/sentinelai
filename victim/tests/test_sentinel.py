import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections import Counter

HERE = os.path.dirname(__file__)
VICTIM = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, VICTIM)
import db
import sentinel
from detector import Detector

LOGS = os.path.join(VICTIM, "logs")


def log(name):
    return os.path.join(LOGS, name)


class PipelineTest(unittest.TestCase):
    def make(self):
        conn = db.connect()
        seen = []
        p = sentinel.Pipeline(conn, Detector(sentinel.load_config()["detector"]),
                              on_incident=lambda inc, i, ml=None: seen.append((inc.kind, i)))
        return conn, p, seen

    def test_replay_stores_events_and_incidents(self):
        conn, p, seen = self.make()
        sentinel.replay([log("ssh-bruteforce-01.log"), log("recon-01.log")], p)
        self.assertEqual(Counter(k for k, _ in seen),
                         Counter({"ssh_bruteforce": 1, "web_recon": 1, "recon_and_bruteforce": 1}))
        self.assertEqual(db.count_events(conn), p.events)
        self.assertEqual(len(db.list_incidents(conn)), 3)
        self.assertEqual({i["src_ip"] for i in db.list_incidents(conn)}, {"192.168.56.20"})

    def test_refused_operator_model_runs_with_model_off(self):
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "operator.json")
            for body in ('{"version": 2}', "not json"):
                with open(bad, "w", encoding="utf-8") as f:
                    f.write(body)
                conn = db.connect()
                cfg = {"operator": {"model_path": bad}}
                self.assertIsNone(sentinel.make_session_tick(d, conn, cfg, None))

    def test_replay_of_clean_log_is_silent(self):
        conn, p, seen = self.make()
        sentinel.replay([log("benign-03.log")], p)
        self.assertEqual((seen, db.list_incidents(conn)), ([], []))
        self.assertGreater(db.count_events(conn), 0)

    def test_follow_style_line_feed_matches_replay(self):
        conn, p, seen = self.make()
        with open(log("ssh-bruteforce-01.log"), encoding="utf-8") as f:
            for line in f.read().splitlines():
                p.feed_line(line)
        self.assertEqual([k for k, _ in seen], ["ssh_bruteforce"])

    def test_cli_replay_prints_json_incidents(self):
        with tempfile.TemporaryDirectory() as d:
            dbfile = os.path.join(d, "t.db")
            out = subprocess.run(
                [sys.executable, os.path.join(VICTIM, "sentinel.py"), "--db", dbfile,
                 "--no-llm", "--no-ml", "--replay", log("ssh-bruteforce-01.log")],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(out.returncode, 0, out.stderr)
            lines = [json.loads(l) for l in out.stdout.splitlines()]
            self.assertEqual([(l["kind"], l["src_ip"]) for l in lines], [("ssh_bruteforce", "192.168.56.20")])
            self.assertIn("1 incidents", out.stderr)
            conn = db.connect(dbfile)
            self.assertEqual(len(db.list_incidents(conn)), 1)
            conn.close()

    def test_cli_requires_exactly_one_mode(self):
        out = subprocess.run([sys.executable, os.path.join(VICTIM, "sentinel.py")],
                             capture_output=True, text=True, timeout=30)
        self.assertNotEqual(out.returncode, 0)


if __name__ == "__main__":
    unittest.main()
