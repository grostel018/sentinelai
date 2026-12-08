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


if __name__ == "__main__":
    unittest.main()
