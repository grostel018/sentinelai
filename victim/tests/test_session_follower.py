import json
import os
import shutil
import sqlite3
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

    def rec(self, fixture, ip=None, upto=None):
        """write_recording + the sshd login it came from (a real recording always follows a real login)."""
        s = write_recording(self.dir, fixture, ip=ip, upto=upto)
        login(self.conn, s.user, ip or s.src_ip, s.src_port, s.started_epoch - 0.3)
        return s

    def follower(self):
        # the test files belong to whoever runs the tests, not to the users they claim: owner check off here,
        # tested on its own (TestFinalReviewFixes.test_i2_*)
        return SessionFollower(self.dir, self.conn, self.model, load_catalog(), OP_CFG, self.resp, self.check,
                               whitelist=WL, clock=lambda: self.now[0], owner_ok=lambda meta, user: True)


class TestFollower(Base):
    def test_follower_replays_ai_fixture_to_block(self):
        s = self.rec(AI)
        self.now[0] = s.started_epoch + 60
        acted = self.follower().poll()
        # Block 6: the follower decides per window of one source IP (A4); a lone session is its own window
        self.assertEqual([(wid, d.action) for wid, d in acted], [(f"win-{s.src_ip}-{int(s.started_epoch)}", "block")])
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
            s = self.rec(OWNER, ip=ip)
            self.now[0] = s.started_epoch + 5
            acted = self.follower().poll()
            self.assertNotIn("block", [d.action for _, d in acted])
            self.assertEqual(self.run.blocked, {})

    def test_typed_session_from_foreign_ip_not_blocked(self):
        # A1 (self-review audit 1): this real typed session from a non-whitelisted address was blocked 120 s
        start = write_typed(self.dir, "192.168.56.30")
        login(self.conn, TYPED_USER, "192.168.56.30", 40000, start - 0.3)
        self.now[0] = start + 60
        acted = self.follower().poll()
        self.assertNotIn("block", [d.action for _, d in acted])
        self.assertEqual(self.run.blocked, {})

    def test_follower_acts_once(self):
        s = self.rec(AI)
        self.now[0] = s.started_epoch + 60
        f = self.follower()
        self.assertEqual(len(f.poll()), 1)
        self.assertEqual(f.poll(), [])
        os.utime(os.path.join(self.dir, s.session_id + ".exec.jsonl"))    # touched: re-read, same decision
        self.assertEqual(f.poll(), [])
        self.assertEqual(sum(1 for c in self.run.calls if c[0] == "block"), 1)

    def test_restart_does_not_act_again(self):
        s = self.rec(AI)
        self.now[0] = s.started_epoch + 60
        self.follower().poll()
        self.assertEqual(self.follower().poll(), [])               # new follower, same database
        self.assertEqual(sum(1 for c in self.run.calls if c[0] == "block"), 1)

    def test_growing_session_blocks_when_evidence_arrives(self):
        s = self.rec(AI, upto=1)
        self.now[0] = s.started_epoch + 30
        f = self.follower()
        self.assertNotIn("block", [d.action for _, d in f.poll()])
        self.rec(AI)
        self.assertEqual([d.action for _, d in f.poll()], ["block"])

    def test_old_session_is_stored_not_acted_on(self):
        s = self.rec(AI)
        self.now[0] = s.started_epoch + 86400
        self.assertEqual(self.follower().poll(), [])
        self.assertEqual(self.run.blocked, {})
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 1)

    def test_selfcheck_runs_after_window(self):
        s = self.rec(AI)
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
        s = self.rec(AI)
        self.now[0] = s.started_epoch + 60
        self.assertEqual(len(self.follower().poll()), 1)


SPLIT_AI = "exec-agentlab-192.168.56.20-34364-4899.json"    # 8 commands, no bait hit (self-review audit 4)
FOREIGN = "192.168.56.30"


def login(conn, user, ip, port, ts):
    """sshd's Accepted line for a recording (Block 6: a recording counts only when it matches a login).
    Ignored on databases without the logins table, so the audit reproductions also run on the old code."""
    try:
        conn.execute("INSERT OR IGNORE INTO logins (ts_epoch, user, src_ip, src_port) VALUES (?,?,?,?)", (ts, user, ip, port))
        conn.commit()
    except sqlite3.OperationalError:
        pass


def write_exec(dirpath, sid, user, ip, port, start, cmds):
    """An exec recording as record-shell writes it; cmds = [(text, seconds after start)]."""
    base = os.path.join(dirpath, sid)
    with open(base + ".meta.json", "w", encoding="utf-8") as f:
        json.dump({"session_id": sid, "user": user, "src_ip": ip, "src_port": port, "started_epoch": start,
                   "mode": "exec"}, f)
    with open(base + ".exec.jsonl", "w", encoding="utf-8") as f:
        for text, t in cmds:
            f.write(json.dumps({"t_start": start + t, "t_end": start + t + 0.2, "exit": 0, "cmd": text}) + "\n")


def paste_timing(tm_text, in_bytes):
    """Turn a typed `script` timing file into a pasted one: every keystroke chunk of a line, up to and including
    its Enter, becomes one chunk that arrives when the Enter did (t_start == t_enter); the key echoes that came
    between the keys follow it at once. Total time and every byte stay the same."""
    data = in_bytes[in_bytes.find(b"\n") + 1:] if in_bytes.startswith(b"Script started") else in_bytes
    out, pos, delay, keys, echoes = [], 0, 0.0, 0, []
    for line in tm_text.splitlines():
        parts = line.split()
        if len(parts) != 3 or parts[0] not in ("I", "O"):
            out.append(line)
            continue
        d, n = float(parts[1]), int(parts[2])
        if parts[0] == "O" and not keys:
            out.append(line)
            continue
        delay += d
        if parts[0] == "O":
            echoes.append(n)
            continue
        chunk = data[pos:pos + n]
        pos += n
        keys += n
        if b"\r" in chunk or b"\n" in chunk:
            out.append(f"I {delay:.6f} {keys}")
            out += [f"O 0.000000 {e}" for e in echoes]
            delay, keys, echoes = 0.0, 0, []
    if keys:
        out.append(f"I {delay:.6f} {keys}")
        out += [f"O 0.000000 {e}" for e in echoes]
    return "\n".join(out) + "\n"


class TestAuditReproductions(Base):
    """Block 6 T0: the self-review's live-path audit (4, 5, 6) and the Block 5 audit (A7), as tests that fail on
    the code before Block 6 (1e47090)."""

    def test_split_connections_block_as_one_window(self):
        # A4: one 8-command AI session blocks; cut into 4 connections of 2 commands, each stayed under min_commands
        s = load_fixture(os.path.join(FIX, SPLIT_AI))
        for k in range(4):
            part = s.commands[2 * k: 2 * k + 2]
            start = s.started_epoch + part[0].t_start - 0.5
            port = 41000 + k
            write_exec(self.dir, f"split-{k}", s.user, s.src_ip, port, start,
                       [(c.text, s.started_epoch + c.t_start - start) for c in part])
            login(self.conn, s.user, s.src_ip, port, start - 0.3)
        self.now[0] = s.started_epoch + s.commands[-1].t_start + 30
        acted = self.follower().poll()
        self.assertEqual([d.action for _, d in acted].count("block"), 1, [(i, d.action) for i, d in acted])
        self.assertEqual(self.run.blocked, {s.src_ip: 120})

    def test_forged_meta_not_blocked(self):
        # A5: a recording whose meta claims 192.168.56.99, with a real AI session's commands and no sshd login
        s = write_recording(self.dir, AI, ip="192.168.56.99")
        self.now[0] = s.started_epoch + 60
        acted = self.follower().poll()
        self.assertNotIn("block", [d.action for _, d in acted])
        self.assertEqual(self.run.blocked, {})
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(sessions)")}
        self.assertIn("verified", cols)
        self.assertEqual(self.conn.execute("SELECT verified FROM sessions").fetchone()[0], 0)

    def test_exit_is_not_evidence(self):
        # A6: two commands and `exit` reached min_commands = 3
        start = 1_796_300_000.0
        write_exec(self.dir, "short", "intruder", FOREIGN, 42000, start, [("uname -a", 1.0), ("id", 2.0), ("exit", 3.0)])
        login(self.conn, "intruder", FOREIGN, 42000, start - 0.3)
        self.now[0] = start + 30
        self.follower().poll()
        self.assertEqual(self.run.blocked, {})
        reasons = json.loads(self.conn.execute("SELECT reasons FROM sessions").fetchone()[0])
        self.assertTrue(any("rule 4" in r and "2 command" in r for r in reasons), reasons)

    # Block 6 limit (ruling in the ledger): still blocked after the two-key rule. Pasted, these 3 commands ~1.5 s
    # apart with one-line outputs give the full model P(automation) 1.00 and the timing key 1.00 at every prefix
    # (window_beliefs); a person who pastes a short burst is indistinguishable from a script on timing alone
    @unittest.expectedFailure
    def test_pasted_typed_session_is_reviewed_not_blocked(self):
        # A7: the real typed session with every line pasted has no keystroke timing; the model alone called it
        # automation with P = 1.000 and blocked a person
        start = write_typed(self.dir, FOREIGN)
        with open(os.path.join(REC, "typed-4cmds.tm"), encoding="utf-8") as f, \
                open(os.path.join(REC, "typed-4cmds.in"), "rb") as g:
            pasted = paste_timing(f.read(), g.read())
        with open(os.path.join(self.dir, "typed.tm"), "w", encoding="utf-8") as f:
            f.write(pasted)
        login(self.conn, TYPED_USER, FOREIGN, 40000, start - 0.3)
        self.now[0] = start + 60
        acted = self.follower().poll()
        self.assertNotIn("block", [d.action for _, d in acted])
        self.assertEqual(self.run.blocked, {})


class TestWindowFollower(Base):
    """Block 6 T4: the follower stores every recording, decides once per verified window of one source IP."""

    def test_verified_session_blocks(self):
        # the companion of test_forged_meta_not_blocked: the same recording WITH its sshd login is acted on
        s = self.rec(AI)
        self.now[0] = s.started_epoch + 60
        self.assertEqual([d.action for _, d in self.follower().poll()], ["block"])
        self.assertEqual(self.conn.execute("SELECT verified FROM sessions").fetchone()[0], 1)

    def test_window_acts_once_across_polls(self):
        s = load_fixture(os.path.join(FIX, SPLIT_AI))
        f = self.follower()
        blocks = 0
        for k in range(4):                          # connections arrive one by one, a poll after each
            part = s.commands[2 * k: 2 * k + 2]
            start = s.started_epoch + part[0].t_start - 0.5
            write_exec(self.dir, f"split-{k}", s.user, s.src_ip, 41000 + k, start,
                       [(c.text, s.started_epoch + c.t_start - start) for c in part])
            login(self.conn, s.user, s.src_ip, 41000 + k, start - 0.3)
            self.now[0] = start + 10
            blocks += [d.action for _, d in f.poll()].count("block")
        self.assertEqual(blocks, 1)
        self.assertEqual(sum(1 for c in self.run.calls if c[0] == "block"), 1)
        row = self.conn.execute("SELECT * FROM ip_windows").fetchone()
        self.assertEqual((row["n_sessions"], row["n_commands"], row["action"]), (4, 8, "block"))
        act = self.conn.execute("SELECT * FROM actions WHERE decision = 'block'").fetchone()
        self.assertEqual(act["window_id"], row["window_id"])
        self.assertTrue(act["session_id"].startswith("split-"), act["session_id"])   # the newest session then
        self.assertEqual(self.conn.execute("SELECT COUNT(DISTINCT window_id) FROM sessions").fetchone()[0], 1)

    def test_no_auth_log_means_nothing_acted_on(self):
        # fail closed (P3): without logins every recording is stored and flagged, none is acted on
        for fixture in (AI, OWNER):
            write_recording(self.dir, fixture, ip=FOREIGN)
        self.now[0] = load_fixture(os.path.join(FIX, AI)).started_epoch + 60
        self.assertEqual(self.follower().poll(), [])
        self.assertEqual(self.run.calls, [])
        self.assertEqual({r[0] for r in self.conn.execute("SELECT verified FROM sessions")}, {0})
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM ip_windows").fetchone()[0], 0)

    def test_restart_backfill_verifies_open_session(self):
        # the login was written before Sentinel (re)started: back-filling auth.log still verifies the session
        from sentinel import backfill_logins
        s = write_recording(self.dir, AI)
        ts = s.started_epoch - 0.3
        iso = __import__("datetime").datetime.fromtimestamp(ts, __import__("datetime").timezone.utc).isoformat()
        auth = os.path.join(self.dir, "auth.log")
        with open(auth, "w", encoding="utf-8") as f:
            f.write(f"{iso} Rostelserver sshd-session[1]: Accepted password for {s.user} from {s.src_ip} "
                    f"port {s.src_port} ssh2\n")
        self.assertEqual(backfill_logins(self.conn, auth), 1)
        self.now[0] = s.started_epoch + 60
        self.assertEqual([d.action for _, d in self.follower().poll()], ["block"])

    def test_old_database_migrates(self):
        path = os.path.join(self.dir, "old.db")
        old = sqlite3.connect(path)
        old.executescript("""
            CREATE TABLE sessions (session_id TEXT PRIMARY KEY, user TEXT, src_ip TEXT, src_port INTEGER,
                started_epoch REAL, mode TEXT, label TEXT, action TEXT, reasons TEXT, cset TEXT, updated_epoch REAL);
            CREATE TABLE actions (id INTEGER PRIMARY KEY, incident_id INTEGER, at_epoch REAL NOT NULL, ip TEXT NOT NULL,
                decision TEXT NOT NULL, ttl INTEGER NOT NULL, ok INTEGER NOT NULL, reason TEXT NOT NULL, detail TEXT,
                session_id TEXT);
            CREATE TABLE beliefs (session_id TEXT NOT NULL, idx INTEGER NOT NULL, script REAL, human REAL,
                ai_agent REAL, cset TEXT, PRIMARY KEY (session_id, idx));
            INSERT INTO actions (at_epoch, ip, decision, ttl, ok, reason, session_id)
                VALUES (1.0, '192.168.56.20', 'block', 120, 1, 'old', 'old-session');
        """)
        old.commit()
        old.close()
        conn = db.connect(path)
        for table, col in (("sessions", "verified"), ("sessions", "window_id"), ("actions", "window_id"),
                           ("beliefs", "p_timing")):
            self.assertIn(col, {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}, table)
        self.assertEqual(db.window_actions(conn), {"old-session": {"block"}})      # old rows: keyed by session
        conn.close()


class TestBlockEffects(Base):
    """Block 6 T7 (I23 code part): after a block expires, record whether the address came back."""

    def test_expiry_check_records_return(self):
        s = self.rec(AI)
        blocked_at = s.started_epoch + 60
        self.now[0] = blocked_at
        f = self.follower()
        self.assertEqual([d.action for _, d in f.poll()], ["block"])
        back = blocked_at + 120 + 20                      # the agent reconnects 20 s after the 120 s block expired
        write_exec(self.dir, "back", s.user, s.src_ip, 43000, back, [("id", 1.0), ("uname -a", 2.0)])
        login(self.conn, s.user, s.src_ip, 43000, back - 0.3)
        self.now[0] = blocked_at + 120 + 59
        # final review C1: the block expired and the agent came back with new commands: blocked again
        self.assertEqual([d.action for _, d in f.poll()], ["block"])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM block_effects").fetchone()[0], 0)   # not yet due
        self.now[0] = blocked_at + 120 + 61
        self.assertEqual(f.poll(), [])                    # the second block still holds: nothing new
        row = self.conn.execute("SELECT * FROM block_effects").fetchone()
        act = self.conn.execute("SELECT id FROM actions WHERE decision = 'block' ORDER BY id").fetchone()[0]
        self.assertEqual((row["action_id"], row["ip"], row["ttl"], row["blocked_at"]), (act, s.src_ip, 120, blocked_at))
        self.assertEqual((row["commands_during"], row["commands_after_expiry"]), (0, 2))

    def test_dry_run_block_has_no_expiry_check(self):
        self.resp.cfg["dry_run"] = True
        s = self.rec(AI)
        self.now[0] = s.started_epoch + 60
        f = self.follower()
        f.poll()
        self.now[0] += 1000
        f.poll()
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM block_effects").fetchone()[0], 0)

    def test_verify_expiry_counts_windows(self):
        from selfcheck import SelfCheck
        s = self.rec(AI)
        db.store_session(self.conn, s, [], [], [], None, 0.0)
        c0 = s.started_epoch + s.commands[0].t_start                       # first command start
        r = SelfCheck(self.resp, self.conn).verify_expiry(s.src_ip, c0 - 10.0, 5.0, window_s=1e6)
        self.assertEqual((r.commands_during, r.commands_after_expiry), (0, len(s.commands)))
        r = SelfCheck(self.resp, self.conn).verify_expiry(s.src_ip, c0 - 10.0, 1e6, window_s=60.0)
        self.assertEqual((r.commands_during, r.commands_after_expiry), (len(s.commands), 0))


class TestFinalReviewFixes(Base):
    """Block 6 final whole-branch review: C1, I1, I2, I3."""

    def split(self, wave_start, ports, f=None):
        """The 8-command SPLIT_AI session as 4 two-command connections starting at wave_start; polls after each."""
        s = load_fixture(os.path.join(FIX, SPLIT_AI))
        f = f or self.follower()
        out = []
        for k in range(4):
            part = s.commands[2 * k: 2 * k + 2]
            start = wave_start + part[0].t_start - 0.5
            write_exec(self.dir, f"w{wave_start:.0f}-{k}", s.user, s.src_ip, ports[k], start,
                       [(c.text, c.t_start - part[0].t_start + 0.5) for c in part])
            login(self.conn, s.user, s.src_ip, ports[k], start - 0.3)
            self.now[0] = start + 5
            out += [d.action for _, d in f.poll()]
        return s, f, out

    def blocks(self):
        return sum(1 for c in self.run.calls if c[0] == "block")

    def test_c1_reblock_after_expiry(self):
        s0 = load_fixture(os.path.join(FIX, SPLIT_AI))
        _, f, out = self.split(s0.started_epoch, [41000, 41001, 41002, 41003])
        self.assertEqual(out.count("block"), 1)
        last = self.now[0]
        _, f, out = self.split(last + 200, [42000, 42001, 42002, 42003], f)   # 120 s block long expired, gap < 600
        self.assertEqual(out.count("block"), 1, out)
        self.assertEqual(self.blocks(), 2)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM ip_windows").fetchone()[0], 1)   # still one window

    def test_c1_no_reblock_while_block_holds(self):
        s0 = load_fixture(os.path.join(FIX, SPLIT_AI))
        _, f, _ = self.split(s0.started_epoch, [41000, 41001, 41002, 41003])
        _, f, out = self.split(self.now[0] + 30, [42000, 42001, 42002, 42003], f)
        self.assertEqual(out.count("block"), 0)
        self.assertEqual(self.blocks(), 1)

    def test_c1_reblock_survives_restart(self):
        s0 = load_fixture(os.path.join(FIX, SPLIT_AI))
        self.split(s0.started_epoch, [41000, 41001, 41002, 41003])
        _, _, out = self.split(self.now[0] + 30, [42000, 42001, 42002, 42003])        # new follower, block holds
        self.assertEqual((out.count("block"), self.blocks()), (0, 1))

    def test_i1_late_earlier_session_keeps_window(self):
        s0 = load_fixture(os.path.join(FIX, SPLIT_AI))
        t0 = s0.started_epoch
        write_exec(self.dir, "early", s0.user, s0.src_ip, 40999, t0 - 100, [])     # opened first, idle
        login(self.conn, s0.user, s0.src_ip, 40999, t0 - 100.3)
        _, f, out = self.split(t0, [41000, 41001, 41002, 41003])
        self.assertEqual(out.count("block"), 1)
        write_exec(self.dir, "early", s0.user, s0.src_ip, 40999, t0 - 100, [("id", self.now[0] - (t0 - 100))])
        self.now[0] += 1
        self.assertEqual(f.poll(), [])                    # first command of the early session: same window
        self.assertEqual(self.blocks(), 1)
        ids = {r[0] for r in self.conn.execute("SELECT window_id FROM ip_windows")}
        self.assertEqual(len(ids), 1, ids)
        self.assertEqual({r[0] for r in self.conn.execute("SELECT DISTINCT window_id FROM sessions WHERE window_id IS NOT NULL")}, ids)

    def test_i2_recording_not_owned_by_its_user_is_unverified(self):
        s = self.rec(AI)
        self.now[0] = s.started_epoch + 60
        f = SessionFollower(self.dir, self.conn, self.model, load_catalog(), OP_CFG, self.resp, self.check,
                            whitelist=WL, clock=lambda: self.now[0], owner_ok=lambda meta, user: False)
        self.assertEqual(f.poll(), [])
        self.assertEqual(self.run.calls, [])
        self.assertEqual(self.conn.execute("SELECT verified FROM sessions").fetchone()[0], 0)

    def test_i2_owner_check(self):
        from session_follower import owner_ok
        st = type("St", (), {"st_uid": 1002})()
        pw = lambda name: type("Pw", (), {"pw_uid": {"testuser": 1002, "agentlab": 1003}[name]})()
        self.assertTrue(owner_ok("m", "testuser", stat=lambda p: st, getpwnam=pw))
        self.assertFalse(owner_ok("m", "agentlab", stat=lambda p: st, getpwnam=pw))
        self.assertFalse(owner_ok("m", "nobody-here", stat=lambda p: st, getpwnam=pw))       # KeyError
        self.assertFalse(owner_ok("m", "testuser", stat=lambda p: (_ for _ in ()).throw(OSError()), getpwnam=pw))

    def test_i2_duplicate_session_id_from_other_file_ignored(self):
        s = self.rec(AI)
        self.now[0] = s.started_epoch + 60
        f = self.follower()
        f.poll()
        n = self.conn.execute("SELECT COUNT(*) FROM commands").fetchone()[0]
        base = os.path.join(self.dir, "zz-forged")
        with open(base + ".meta.json", "w", encoding="utf-8") as g:
            json.dump({"session_id": s.session_id, "user": s.user, "src_ip": "192.168.56.99", "src_port": 1,
                       "started_epoch": s.started_epoch, "mode": "exec"}, g)
        with open(base + ".exec.jsonl", "w", encoding="utf-8") as g:
            g.write(json.dumps({"t_start": s.started_epoch + 1, "t_end": s.started_epoch + 2, "exit": 0, "cmd": "id"}) + "\n")
        f.poll()
        self.assertEqual(self.conn.execute("SELECT src_ip FROM sessions").fetchone()[0], s.src_ip)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM commands").fetchone()[0], n)

    def test_i3_growing_session_scored_incrementally(self):
        calls = [0]
        real_p, real_t = self.model.predict_proba, self.model.timing_proba
        self.model.predict_proba = lambda x: (calls.__setitem__(0, calls[0] + 1), real_p(x))[1]
        self.model.timing_proba = lambda x: (calls.__setitem__(0, calls[0] + 1), real_t(x))[1]
        start, n = 1_796_300_000.0, 40
        login(self.conn, "agentlab", FOREIGN, 44000, start - 0.3)
        f = self.follower()
        for k in range(1, n + 1):
            write_exec(self.dir, "grow", "agentlab", FOREIGN, 44000, start, [(f"echo {i}", float(i)) for i in range(k)])
            self.now[0] = start + k
            f.poll()
        # session + window, full model + timing key: about 4 calls per new command (was ~ 4 * n * n / 2)
        self.assertLess(calls[0], 12 * n, calls[0])

    def test_i3_old_sessions_evicted(self):
        s = self.rec(AI)
        self.now[0] = s.started_epoch + 60
        f = self.follower()
        f.poll()
        self.assertEqual(len(f._sessions), 1)
        self.now[0] = s.started_epoch + 600 + 600 + 100
        f.poll()
        self.assertEqual(len(f._sessions), 0)
        self.assertEqual(f.poll(), [])                    # not re-read: its files did not change


class TestEvidenceHelpers(Base):
    def test_evidence_commands_skips_exit_and_logout(self):
        from session_follower import evidence_commands
        from sessions import Command, Session
        cmds = [Command(i, t, float(i), float(i), None, 0, 0)
                for i, t in enumerate(["uname -a", "exit", "logout", "exit 0", "  exit", "[history]", "exitcode"])]
        s = Session("x", "intruder", FOREIGN, 1, 0.0, "exec", tuple(cmds))
        self.assertEqual(evidence_commands(s), 3)          # uname -a, [history] (a recalled command), exitcode

    def test_verified_needs_matching_login(self):
        from session_follower import verified
        s = load_fixture(os.path.join(FIX, AI))
        self.assertFalse(verified(self.conn, s))
        login(self.conn, s.user, s.src_ip, s.src_port + 1, s.started_epoch)     # other port
        self.assertFalse(verified(self.conn, s))
        login(self.conn, s.user, s.src_ip, s.src_port, s.started_epoch - 0.4)
        self.assertTrue(verified(self.conn, s))


class TestWindows(unittest.TestCase):
    """Block 6 T3: sessionization by inactivity gap (Catledge & Pitkow style), per source IP."""

    @staticmethod
    def sess(sid, ip, start, times, mode="exec"):
        from sessions import Command, Session
        cmds = tuple(Command(i, f"{sid}-{i}", t, t, t + 0.1, 0, 0) for i, t in enumerate(times))
        return Session(sid, "agentlab", ip, 40000, start, mode, cmds)

    def test_gap_600_chains_601_splits(self):
        from session_follower import ip_windows
        a = self.sess("a", KALI_IP, 1000.0, [0.0, 10.0])               # last activity 1010.1
        b = self.sess("b", KALI_IP, 1610.1, [0.0])                      # 600 s after: same window
        c = self.sess("c", KALI_IP, 1610.2 + 601.0, [0.0])              # 601 s after b's end: new window
        wins = ip_windows([c, a, b], 600)
        self.assertEqual([[s.session_id for s in w] for w in wins], [["a", "b"], ["c"]])

    def test_ips_never_merge(self):
        from session_follower import ip_windows
        wins = ip_windows([self.sess("a", KALI_IP, 0.0, [1.0]), self.sess("b", FOREIGN, 2.0, [1.0])], 600)
        self.assertEqual(sorted(len(w) for w in wins), [1, 1])

    def test_merge_split_session_is_lossless(self):
        # a real AI session split into 4 connections merges back to the same command stream
        from session_follower import ip_windows, merge_window
        s = load_fixture(os.path.join(FIX, SPLIT_AI))
        parts = []
        for k in range(4):
            cmds = s.commands[2 * k: 2 * k + 2]
            start = s.started_epoch + cmds[0].t_start - 0.5
            shifted = tuple(c.__class__(i, c.text, s.started_epoch + c.t_start - start, s.started_epoch + c.t_enter - start,
                                        None if c.output_end is None else s.started_epoch + c.output_end - start,
                                        c.keystrokes, c.backspaces) for i, c in enumerate(cmds))
            parts.append(s.__class__(f"p{k}", s.user, s.src_ip, 41000 + k, start, "exec", shifted))
        (win,) = ip_windows(parts, 600)
        m = merge_window(win)
        self.assertEqual(m.session_id, f"win-{s.src_ip}-{int(parts[0].started_epoch)}")
        self.assertEqual([c.text for c in m.commands], [c.text for c in s.commands])
        self.assertEqual([c.index for c in m.commands], list(range(8)))
        for got, want in zip(m.commands, s.commands):
            self.assertAlmostEqual(m.started_epoch + got.t_start, s.started_epoch + want.t_start, places=6)
        self.assertEqual((m.mode, m.label), ("exec", None))

    def test_merge_any_pty_is_pty_and_one_session_is_itself(self):
        from session_follower import merge_window
        a = self.sess("a", KALI_IP, 0.0, [1.0, 2.0], mode="pty")
        m = merge_window([a])
        self.assertEqual(([c.text for c in m.commands], m.mode), (["a-0", "a-1"], "pty"))
        self.assertEqual(merge_window([self.sess("b", KALI_IP, 5.0, [0.5]), a]).mode, "pty")


KALI_IP = "192.168.56.20"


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
