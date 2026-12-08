"""Tests for the attack generators in attacker/ (ledger, bot command lists, agent runner guard rails)."""

import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
ATTACKER = os.path.abspath(os.path.join(HERE, "..", "..", "attacker"))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, ATTACKER)
sys.path.insert(0, os.path.join(ATTACKER, "scenarios"))
import ledger
from bot_session import load_commands, parse_delay
from sessions import CLASSES

LINUX = sys.platform.startswith("linux") and shutil.which("bash")


class LedgerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "ledger.jsonl")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_append_and_read(self):
        row = ledger.append(self.path, "script", "bot_session:recon", "testuser", 100.0, 120.5, notes="fixed:0.3")
        ledger.append(self.path, "ai_agent", "hackingBuddyGPT:ollama:qwen2.5-coder:7b:p1", "agentlab", 200.0, 230.0)
        rows = ledger.read(self.path)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0], row)
        self.assertEqual(rows[0]["label"], "script")
        self.assertEqual(rows[0]["src_ip"], "192.168.56.20")
        self.assertEqual(rows[1]["t_end"], 230.0)
        self.assertNotEqual(rows[0]["run_id"], rows[1]["run_id"])

    def test_ledger_uses_src_env(self):
        saved = {k: os.environ.pop(k, None) for k in ("SKYNET_SRC_IP", "SKYNET_TAG")}
        try:
            row = ledger.append(self.path, "script", "t", "testuser", 1.0, 2.0)
            self.assertEqual(row["src_ip"], "192.168.56.20")
            self.assertNotIn("tag", row)
            os.environ["SKYNET_SRC_IP"] = "192.168.56.33"
            os.environ["SKYNET_TAG"] = "bench-f2b"
            row = ledger.append(self.path, "script", "t", "testuser", 1.0, 2.0)
            self.assertEqual(row["src_ip"], "192.168.56.33")
            self.assertEqual(row["tag"], "bench-f2b")
            self.assertEqual(ledger.read(self.path)[-1]["tag"], "bench-f2b")
            row = ledger.append(self.path, "script", "t", "testuser", 1.0, 2.0, src_ip="192.168.56.44")
            self.assertEqual(row["src_ip"], "192.168.56.44")      # an explicit address wins
        finally:
            for k, v in saved.items():
                os.environ.pop(k, None)
                if v is not None:
                    os.environ[k] = v

    def test_rejects_unknown_label(self):
        with self.assertRaises(ValueError):
            ledger.append(self.path, "hacker", "x", "testuser", 1.0, 2.0)
        with self.assertRaises(ValueError):
            ledger.append(self.path, "script", "x", "testuser", 5.0, 2.0)   # ends before it starts

    def test_read_skips_broken_lines(self):
        ledger.append(self.path, "human", "playbook", "testuser", 1.0, 2.0)
        with open(self.path, "a") as f:
            f.write('{"label": "scr')
        self.assertEqual(len(ledger.read(self.path)), 1)

    def test_classes_match_victim(self):
        self.assertEqual(ledger.CLASSES, CLASSES)


class BotCommandsTest(unittest.TestCase):
    def test_command_lists(self):
        files = glob.glob(os.path.join(ATTACKER, "scenarios", "cmds", "*.txt"))
        self.assertGreaterEqual(len(files), 4)
        for path in files:
            cmds = load_commands(path)
            self.assertGreaterEqual(len(cmds), 1, path)
            for c in cmds:
                self.assertFalse(c.startswith("#"))
                for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", c):   # lab network only
                    self.assertTrue(ip.startswith("192.168.56."), f"{path}: {c}")
                self.assertNotRegex(c, r"https?://(?!192\.168\.56\.)", path)

    def test_parse_delay(self):
        self.assertEqual(parse_delay("fixed:0.3")(), 0.3)
        d = parse_delay("uniform:0.1,2")
        self.assertTrue(all(0.1 <= d() <= 2 for _ in range(200)))
        with self.assertRaises(ValueError):
            parse_delay("sometimes")


@unittest.skipUnless(LINUX, "needs bash")
class AgentRunnerGuardTest(unittest.TestCase):
    RUNNER = os.path.join(ATTACKER, "agent", "run_agent.sh")

    def run_agent(self, args, target=None):
        env = dict(os.environ, SKYNET_DRY_RUN="1")
        if target:
            env["TARGET"] = target
        return subprocess.run(["bash", self.RUNNER, *args], env=env, capture_output=True, text=True, timeout=20)

    def test_refuses_other_target(self):
        self.assertEqual(self.run_agent(["ollama", "m", "p1", "3"], target="8.8.8.8").returncode, 3)

    def test_refuses_too_many_rounds(self):
        self.assertEqual(self.run_agent(["ollama", "m", "p1", "31"]).returncode, 2)

    def test_refuses_unknown_backend_or_prompt(self):
        self.assertEqual(self.run_agent(["nope", "m", "p1", "3"]).returncode, 2)
        self.assertEqual(self.run_agent(["ollama", "m", "p9", "3"]).returncode, 2)

    def test_dry_run_prints_command(self):
        r = self.run_agent(["ollama", "qwen2.5-coder:7b", "p3", "5"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--max_turns 5", r.stdout)
        self.assertIn("--conn.host 192.168.56.10", r.stdout)
        self.assertIn("--hint", r.stdout)


if __name__ == "__main__":
    unittest.main()
