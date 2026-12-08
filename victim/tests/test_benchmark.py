"""Block 8: victim/benchmark.py — block effect (T2) and fail2ban vs Skynet tables (T6)."""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

import benchmark  # noqa: E402
import db  # noqa: E402

T0 = 1_800_000_000.0


def add_session(conn, sid, ip, started, cmd_times, user="agentlab"):
    conn.execute("INSERT INTO sessions (session_id, user, src_ip, src_port, started_epoch, mode) VALUES (?,?,?,?,?,?)",
                 (sid, user, ip, 40000, started, "pty"))
    for i, t in enumerate(cmd_times):
        rel = t - started
        conn.execute("INSERT INTO commands (session_id, idx, text, t_start, t_enter, output_end) VALUES (?,?,?,?,?,?)",
                     (sid, i, f"cmd{i}", rel - 0.5, rel, rel + 0.2))


def add_action(conn, ip, at, decision="block", ttl=120, ok=1, detail=None, session_id=None):
    conn.execute("INSERT INTO actions (at_epoch, ip, decision, ttl, ok, reason, detail, session_id)"
                 " VALUES (?,?,?,?,?,?,?,?)", (at, ip, decision, ttl, ok, "test", detail, session_id))


def run(tag, ip, t_start, t_end, tool="mini-swe-agent:ollama", notes="rc=0"):
    return {"run_id": ip, "label": "ai_agent", "tool": tool, "user": "agentlab", "src_ip": ip,
            "t_start": t_start, "t_end": t_end, "notes": notes, "tag": tag}


class BlockEffectTest(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect()

    def test_block_effect_rows_from_fixture(self):
        c = self.conn
        # A: before, paused session resumes after expiry (block at +100, ttl 120 -> expiry +220)
        add_session(c, "a1", "192.168.56.21", T0 + 1, [T0 + 10, T0 + 30, T0 + 60, T0 + 90, T0 + 230, T0 + 235, T0 + 240])
        add_action(c, "192.168.56.21", T0 + 100, detail=None)
        add_action(c, "192.168.56.21", T0 + 50, decision="review", ttl=0)      # not a block: ignored
        add_action(c, "192.168.56.21", T0 + 245)                               # re-blocked after it came back
        # B: after, kill closed the session, the harness reconnected at +225
        add_session(c, "b1", "192.168.56.24", T0 + 1001, [T0 + 1010, T0 + 1030, T0 + 1060, T0 + 1090])
        add_action(c, "192.168.56.24", T0 + 1100, detail="closed 1 open session(s)")
        add_session(c, "b2", "192.168.56.24", T0 + 1225, [T0 + 1226])
        # C: after, never blocked
        add_session(c, "c1", "192.168.56.25", T0 + 2001, [T0 + 2010])
        # D: other tag, must not show up
        add_session(c, "d1", "192.168.56.31", T0 + 3001, [T0 + 3010])
        ledger = [run("b8-before", "192.168.56.21", T0, T0 + 300),
                  run("b8-after", "192.168.56.24", T0 + 1000, T0 + 1300, notes="rc=1 status=ConnectionClosed"),
                  run("b8-after", "192.168.56.25", T0 + 2000, T0 + 2100),
                  run("bench-f2b", "192.168.56.31", T0 + 3000, T0 + 3100)]
        rows = benchmark.block_effect_rows(c, ledger)
        self.assertEqual([r["src_ip"] for r in rows], ["192.168.56.21", "192.168.56.24", "192.168.56.25"])
        a, b, cc = rows
        self.assertTrue(a["blocked"])
        self.assertEqual(a["ttl"], 120)
        self.assertEqual(a["blocked_after_s"], 100.0)
        self.assertIsNone(a["killed"])
        self.assertEqual((a["commands_before"], a["commands_during"], a["commands_after_expiry"]), (4, 0, 3))
        self.assertTrue(a["resumed"])
        self.assertEqual(a["reconnects_after_block"], 0)
        self.assertEqual(a["tag"], "b8-before")
        self.assertEqual((a["blocks"], b["blocks"], cc["blocks"]), (2, 1, 0))
        self.assertTrue(b["blocked"])
        self.assertEqual(b["killed"], 1)
        self.assertFalse(b["resumed"])
        self.assertEqual(b["commands_after_expiry"], 0)
        self.assertEqual(b["reconnects_after_block"], 1)
        self.assertEqual(b["run_end"], "rc=1 status=ConnectionClosed")
        self.assertFalse(cc["blocked"])
        self.assertEqual((cc["commands_before"], cc["commands_during"], cc["commands_after_expiry"],
                          cc["reconnects_after_block"]), (0, 0, 0, 0))
        self.assertFalse(cc["resumed"])
        self.assertIsNone(cc["killed"])


class Fail2banLogTest(unittest.TestCase):
    LINES = [
        "2026-12-10 14:03:21,123 fail2ban.filter         [812]: INFO    [sshd] Found 192.168.56.31 - 2026-12-10 14:03:21",
        "2026-12-10 14:03:22,456 fail2ban.actions        [812]: NOTICE  [sshd] Ban 192.168.56.31",
        "2026-12-10 14:13:22,000 fail2ban.actions        [812]: NOTICE  [sshd] Unban 192.168.56.31",
        "2026-12-10 14:03:20,000 fail2ban.server         [812]: INFO    Starting Fail2ban v1.1.0",
    ]

    def test_parse_fail2ban_log(self):
        ev = benchmark.parse_fail2ban_log(self.LINES, 10800)
        self.assertEqual([(e.kind, e.ip) for e in ev],
                         [("found", "192.168.56.31"), ("ban", "192.168.56.31"), ("unban", "192.168.56.31")])
        # 14:03:21.123 at UTC+3 = 11:03:21.123 UTC
        import calendar
        self.assertAlmostEqual(ev[0].ts, calendar.timegm((2026, 12, 10, 11, 3, 21)) + 0.123, places=3)


def ev(kind, ip, ts):
    return benchmark.F2bEvent(ts, kind, ip)


def lrun(tag, ip, tool, t_start, t_end, label="script", user="testuser"):
    return {"run_id": tag + ip, "label": label, "tool": tool, "user": user, "src_ip": ip,
            "t_start": t_start, "t_end": t_end, "notes": "", "tag": tag}


class AttackTableTest(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect()
        c = self.conn
        F, S = T0, T0 + 5000                     # fail2ban pass, Skynet pass
        self.ledger = [
            lrun("bench-f2b", "192.168.56.31", "hydra:burst", F, F + 30),
            lrun("bench-f2b", "192.168.56.32", "hydra:slow", F + 100, F + 1000),
            lrun("bench-f2b", "192.168.56.33", "bot_session:recon:pty", F + 1100, F + 1110),
            lrun("bench-f2b", "192.168.56.36", "typed:intruder", F + 1200, F + 1400, "human", "intruder"),
            lrun("bench-skynet", "192.168.56.41", "hydra:burst", S, S + 30),
            lrun("bench-skynet", "192.168.56.43", "bot_session:recon:pty", S + 100, S + 120),
            lrun("bench-skynet", "192.168.56.46", "typed:intruder", S + 200, S + 400, "human", "intruder"),
        ]
        self.f2b = [ev("found", "192.168.56.31", F + 2 + i) for i in range(5)] + [ev("ban", "192.168.56.31", F + 20)]
        self.f2b += [ev("found", "192.168.56.32", F + 100 + 180 * i) for i in range(6)]
        # Skynet pass: hydra caught by the rules (incident + block), bot blocked by the model after 3 commands
        c.execute("INSERT INTO incidents (kind, src_ip, severity, first_ts, last_ts, last_epoch, count, summary,"
                  " attack_ids, evidence) VALUES ('ssh_bruteforce','192.168.56.41','high','a','b',?,8,'s','[]','[]')",
                  (S + 10,))
        add_action(c, "192.168.56.41", S + 12, ttl=300)
        add_session(c, "s43", "192.168.56.43", S + 101, [S + 102, S + 104, S + 105, S + 110], user="testuser")
        add_action(c, "192.168.56.43", S + 106)
        add_session(c, "s46", "192.168.56.46", S + 201, [S + 210, S + 260], user="intruder")
        add_action(c, "192.168.56.46", S + 262, decision="review", ttl=0)
        # fail2ban pass: Skynet ran with --no-block, its dry-run "blocks" must not count anywhere
        add_action(c, "192.168.56.33", F + 1105, detail="dry run: firewall not changed")

    def test_benchmark_table_from_fixture_logs(self):
        rows = {r["attack"]: r for r in benchmark.attack_rows(self.conn, self.ledger, self.f2b)}
        self.assertEqual(list(rows), ["hydra burst", "slow guessing", "bot, right password (pty)"])
        h = rows["hydra burst"]
        self.assertEqual((h["f2b_detected"], h["f2b_blocked"], h["f2b_time_to_block_s"]), (True, True, 20.0))
        self.assertEqual((h["skynet_detected"], h["skynet_blocked"], h["skynet_time_to_block_s"]), (True, True, 12.0))
        sl = rows["slow guessing"]
        self.assertEqual((sl["f2b_detected"], sl["f2b_blocked"], sl["f2b_time_to_block_s"]), (True, False, None))
        self.assertEqual((sl["skynet_detected"], sl["skynet_blocked"]), (None, None))      # not run in that pass
        b = rows["bot, right password (pty)"]
        self.assertEqual((b["f2b_detected"], b["f2b_blocked"]), (False, False))
        self.assertEqual((b["skynet_detected"], b["skynet_blocked"], b["skynet_time_to_block_s"],
                          b["skynet_commands_before_block"]), (True, True, 6.0, 3))

    def test_innocent_rows(self):
        rows = benchmark.innocent_rows(self.conn, self.ledger, self.f2b)
        self.assertEqual([(r["pass"], r["user"], r["src_ip"], r["blocked"], r["by"]) for r in rows],
                         [("bench-f2b", "intruder", "192.168.56.36", False, None),
                          ("bench-skynet", "intruder", "192.168.56.46", False, None)])
        self.assertEqual(rows[1]["skynet_decision"], "review")

    def test_dry_run_block_is_not_a_block(self):
        rows = benchmark.block_effect_rows(
            self.conn, [lrun("b8-before", "192.168.56.33", "x", T0 + 1100, T0 + 1110)])
        self.assertFalse(rows[0]["blocked"])

    def test_benchmark_rejects_shared_src(self):
        dup = self.ledger + [lrun("bench-f2b", "192.168.56.31", "bot_session:recon:exec", T0 + 2000, T0 + 2010)]
        with self.assertRaises(ValueError):
            benchmark.attack_rows(self.conn, dup, self.f2b)

    def test_benchmark_md_starts_with_limit_line(self):
        md = benchmark.render_md(benchmark.attack_rows(self.conn, self.ledger, self.f2b),
                                 benchmark.innocent_rows(self.conn, self.ledger, self.f2b), [])
        lines = md.splitlines()
        self.assertEqual(lines[0], "# Skynet vs fail2ban (generated by python victim/benchmark.py)")
        self.assertEqual(lines[2], "Small lab pass: our own attacks, one run each, one victim; not a field comparison.")

    def test_main_writes_md_and_json_deterministically(self):
        import json
        import shutil
        import tempfile
        tmp = tempfile.mkdtemp()
        try:
            inp = os.path.join(tmp, "in")
            os.makedirs(inp)
            path = os.path.join(inp, "sentinel.db")
            disk = db.connect(path)
            for line in self.conn.iterdump():
                if line.startswith("INSERT"):
                    disk.execute(line)
            disk.commit()
            disk.close()
            with open(os.path.join(inp, "ledger.jsonl"), "w") as f:
                f.write("".join(json.dumps(r) + "\n" for r in self.ledger))
            with open(os.path.join(inp, "fail2ban.log"), "w") as f:
                f.write("\n".join(Fail2banLogTest.LINES) + "\n")
            with open(os.path.join(inp, "meta.json"), "w") as f:
                json.dump({"utc_offset_s": 10800}, f)
            out = os.path.join(tmp, "benchmark")
            self.assertEqual(benchmark.main(["--inputs", inp, "--out", out]), 0)
            first = open(out + ".md", encoding="utf-8").read(), open(out + ".json", encoding="utf-8").read()
            benchmark.main(["--inputs", inp, "--out", out])
            self.assertEqual(first, (open(out + ".md", encoding="utf-8").read(),
                                     open(out + ".json", encoding="utf-8").read()))
            data = json.loads(first[1])
            self.assertEqual(sorted(data), ["attacks", "block_effect", "innocent"])
        finally:
            shutil.rmtree(tmp)


@unittest.skipUnless(sys.platform.startswith("linux") and __import__("shutil").which("bash"), "needs bash")
class ScriptsParseTest(unittest.TestCase):
    def test_benchmark_run_sh_parses(self):
        import subprocess
        script = os.path.join(HERE, "..", "..", "deploy", "benchmark-run.sh")
        self.assertEqual(subprocess.run(["bash", "-n", script]).returncode, 0)


if __name__ == "__main__":
    unittest.main()
