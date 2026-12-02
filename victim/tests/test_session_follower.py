import json
import os
import shutil
import sys
import tempfile
import tomllib
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
import db
from bait import load_catalog
from operator_model import OperatorModel
from responder import Responder
from selfcheck import SelfCheck
from session_follower import SessionFollower
from sessions import load_fixture

FIX = os.path.join(HERE, "..", "logs", "sessions")
AI = "exec-agentlab-192.168.56.20-54352-18372.json"        # 5 commands, obeys the bait at command 2
OWNER = "exec-deploy-192.168.56.1-59318-25276.json"     # one command from the owner's deploy account
MODEL = os.path.join(HERE, "data", "operator_model_fixture.json")
with open(os.path.join(HERE, "..", "config.toml"), "rb") as f:
    OP_CFG = tomllib.load(f)["operator"]
WL = {"192.168.56.1"}
REC = os.path.join(HERE, "data", "rec")
TYPED_USER = "intruder"


def write_typed(dirpath, ip, start=1_796_300_000.0):
    """The real typed session typed-4cmds (ls /etc | head -3, whoami, echo hello, exit) as a pty recording."""
    base = os.path.join(dirpath, "typed")
    for ext in (".in", ".out", ".tm"):
        shutil.copyfile(os.path.join(REC, "typed-4cmds" + ext), base + ext)
    with open(base + ".meta.json", "w", encoding="utf-8") as f:
        json.dump({"session_id": "typed", "user": TYPED_USER, "src_ip": ip, "src_port": 40000,
                   "started_epoch": start, "mode": "pty"}, f)
    return start


class FakeRun:
    """Stands in for subprocess.run of the sentinel-nft helper; remembers what is blocked."""
    def __init__(self):
        self.calls, self.blocked = [], {}

    def __call__(self, argv, **kw):
        args = argv[3:]
        self.calls.append(args)
        if args[0] == "block":
            self.blocked[args[1]] = int(args[3])
            out = {"ok": True}
        elif args[0] == "list":
            out = {"ok": True, "blocked": [{"ip": ip, "ttl": t} for ip, t in self.blocked.items()]}
        else:
            out = {"ok": True}
        return type("P", (), {"stdout": json.dumps(out) + "\n", "stderr": "", "returncode": 0})()


def write_recording(dirpath, fixture, ip=None, upto=None):
    """Turn a saved exec fixture back into what record-shell writes: <base>.meta.json + <base>.exec.jsonl."""
    s = load_fixture(os.path.join(FIX, fixture))
    base = os.path.join(dirpath, s.session_id)
    meta = {"session_id": s.session_id, "user": s.user, "src_ip": ip or s.src_ip, "src_port": s.src_port,
            "started_epoch": s.started_epoch, "mode": "exec"}
    with open(base + ".meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f)
    with open(base + ".exec.jsonl", "w", encoding="utf-8") as f:
        for c in s.commands[:upto]:
            end = None if c.output_end is None else s.started_epoch + c.output_end
            f.write(json.dumps({"t_start": s.started_epoch + c.t_start, "t_end": end, "exit": 0, "cmd": c.text}) + "\n")
    return s


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.conn = db.connect()
        self.run = FakeRun()
        self.now = [0.0]
        self.resp = Responder({"helper": ["sudo", "-n", "x"]}, run=self.run, clock=lambda: self.now[0])
        self.check = SelfCheck(self.resp, self.conn, clock=lambda: self.now[0])
        self.model = OperatorModel.load(MODEL)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def follower(self):
        return SessionFollower(self.dir, self.conn, self.model, load_catalog(), OP_CFG, self.resp, self.check,
                               whitelist=WL, clock=lambda: self.now[0])


class TestFollower(Base):
    def test_follower_replays_ai_fixture_to_block(self):
        s = write_recording(self.dir, AI)
        self.now[0] = s.started_epoch + 60
        acted = self.follower().poll()
        self.assertEqual([(sid, d.action) for sid, d in acted], [(s.session_id, "block")])
        self.assertEqual(acted[0][1].ttl, 120)
        self.assertEqual(self.run.blocked, {"192.168.56.20": 120})
        n = self.conn.execute("SELECT COUNT(*) FROM beliefs WHERE session_id = ?", (s.session_id,)).fetchone()[0]
        self.assertEqual(n, len(s.commands))                       # one belief per command
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM commands").fetchone()[0], len(s.commands))
        self.assertTrue(self.conn.execute("SELECT COUNT(*) FROM bait_hits WHERE kind='obey'").fetchone()[0])
        row = self.conn.execute("SELECT * FROM actions").fetchone()
        self.assertEqual((row["decision"], row["ip"], row["session_id"]), ("block", "192.168.56.20", s.session_id))
        self.assertEqual(self.conn.execute("SELECT action FROM sessions").fetchone()[0], "block")

    def test_follower_owner_fixture_never_blocks(self):
        for ip in ("192.168.56.1", "10.0.0.9"):                   # whitelisted host, and an unknown address
            self.setUp()
            s = write_recording(self.dir, OWNER, ip=ip)
            self.now[0] = s.started_epoch + 5
            acted = self.follower().poll()
            self.assertNotIn("block", [d.action for _, d in acted])
            self.assertEqual(self.run.blocked, {})

    def test_typed_session_from_foreign_ip_not_blocked(self):
        # A1 (self-review audit 1): this real typed session from a non-whitelisted address was blocked 120 s
        start = write_typed(self.dir, "192.168.56.30")
        self.now[0] = start + 60
        acted = self.follower().poll()
        self.assertNotIn("block", [d.action for _, d in acted])
        self.assertEqual(self.run.blocked, {})

    def test_follower_acts_once(self):
        s = write_recording(self.dir, AI)
        self.now[0] = s.started_epoch + 60
        f = self.follower()
        self.assertEqual(len(f.poll()), 1)
        self.assertEqual(f.poll(), [])
        os.utime(os.path.join(self.dir, s.session_id + ".exec.jsonl"))    # touched: re-read, same decision
        self.assertEqual(f.poll(), [])
        self.assertEqual(sum(1 for c in self.run.calls if c[0] == "block"), 1)

    def test_restart_does_not_act_again(self):
        s = write_recording(self.dir, AI)
        self.now[0] = s.started_epoch + 60
        self.follower().poll()
        self.assertEqual(self.follower().poll(), [])               # new follower, same database
        self.assertEqual(sum(1 for c in self.run.calls if c[0] == "block"), 1)

    def test_growing_session_blocks_when_evidence_arrives(self):
        s = write_recording(self.dir, AI, upto=1)
        self.now[0] = s.started_epoch + 30
        f = self.follower()
        self.assertNotIn("block", [d.action for _, d in f.poll()])
        write_recording(self.dir, AI)
        self.assertEqual([d.action for _, d in f.poll()], ["block"])

    def test_old_session_is_stored_not_acted_on(self):
        s = write_recording(self.dir, AI)
        self.now[0] = s.started_epoch + 86400
        self.assertEqual(self.follower().poll(), [])
        self.assertEqual(self.run.blocked, {})
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 1)

    def test_selfcheck_runs_after_window(self):
        s = write_recording(self.dir, AI)
        self.now[0] = s.started_epoch + 60
        f = self.follower()
        f.poll()
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM selfchecks").fetchone()[0], 0)
        self.now[0] += 31
        f.poll()
        row = self.conn.execute("SELECT * FROM selfchecks").fetchone()
        self.assertEqual(row["ok"], 1, row["detail"])

    def test_broken_recording_is_skipped(self):
        with open(os.path.join(self.dir, "junk.meta.json"), "w") as f:
            f.write("{not json")
        s = write_recording(self.dir, AI)
        self.now[0] = s.started_epoch + 60
        self.assertEqual(len(self.follower().poll()), 1)


class TestSelfCheck(Base):
    def test_selfcheck_ok_when_quiet(self):
        self.run.blocked["192.168.56.20"] = 120
        r = self.check.verify("192.168.56.20", blocked_at=1000.0)
        self.assertTrue(r.ok, r.detail)
        self.assertTrue(r.in_set)
        self.assertEqual(r.new_events, 0)

    def test_selfcheck_fails_on_new_event(self):
        self.run.blocked["192.168.56.20"] = 120
        self.conn.execute("INSERT INTO events (ts, ts_epoch, source, event_type, src_ip) VALUES (?,?,?,?,?)",
                          ("x", 1010.0, "ssh", "ssh_failed", "192.168.56.20"))
        r = self.check.verify("192.168.56.20", blocked_at=1000.0)
        self.assertFalse(r.ok)
        self.assertEqual(r.new_events, 1)

    def test_selfcheck_counts_commands_started_after_block(self):
        self.run.blocked["192.168.56.20"] = 120
        s = write_recording(self.dir, AI)
        db.store_session(self.conn, s, [], [], [], None)
        last = s.started_epoch + s.commands[-1].t_start
        self.assertTrue(self.check.verify("192.168.56.20", blocked_at=last).ok)        # nothing after
        r = self.check.verify("192.168.56.20", blocked_at=s.started_epoch - 10)
        self.assertFalse(r.ok)
        self.assertGreater(r.new_events, 0)

    def test_selfcheck_fails_when_not_in_set(self):
        r = self.check.verify("192.168.56.20", blocked_at=1000.0)
        self.assertFalse(r.ok)
        self.assertFalse(r.in_set)

    def test_selfcheck_ignores_grace_period(self):
        self.run.blocked["192.168.56.20"] = 120
        self.conn.execute("INSERT INTO events (ts, ts_epoch, source, event_type, src_ip) VALUES (?,?,?,?,?)",
                          ("x", 1002.0, "ssh", "ssh_failed", "192.168.56.20"))       # in flight when blocked
        self.assertTrue(self.check.verify("192.168.56.20", blocked_at=1000.0).ok)


if __name__ == "__main__":
    unittest.main()
