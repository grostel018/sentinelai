"""Block 4: mini-swe-agent drives ONE interactive pty SSH session on the victim (attacker/agent/mswea_env.py).

The adapter must send each command as one chunk and nothing else (no PS1/stty/echo $?: those would be harness
fingerprints in our data), stay locked to the victim, and never hang on a full-screen program. These tests use a
fake channel; on Kali (paramiko + mini-swe-agent installed) the same file runs without skips.
"""
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.join(HERE, "..", "..", "attacker", "agent")
sys.path.insert(0, AGENT)
sys.path.insert(0, os.path.join(AGENT, ".."))
import mswea_env  # noqa: E402
from mswea_env import SUBMIT, TARGET, SshPtyEnvironment, Submitted, clean_output, output_done, strip_ansi  # noqa: E402

PROMPT = "agentlab@rostelserver:~$ "


class FakeChannel:
    """Scripted pty: replies[i] is sent back after the i-th write that ends in a newline."""

    def __init__(self, replies=(), banner="Welcome\r\n" + PROMPT):
        self.sent, self.replies, self.out = [], list(replies), banner.encode()

    def send(self, data):
        self.sent.append(data)
        if data.endswith(b"\n") and self.replies:
            self.out += self.replies.pop(0).encode()
        return len(data)

    def recv_ready(self):
        return bool(self.out)

    def recv(self, n):
        chunk, self.out = self.out[:n], self.out[n:]
        return chunk

    def close(self):
        pass


def env(ch, timeout=2):
    return SshPtyEnvironment(password="x", timeout=timeout, channel=ch)


class TestHelpers(unittest.TestCase):
    def test_strip_ansi(self):
        self.assertEqual(strip_ansi("\x1b[?2004h\x1b[01;32muser\x1b[0m$ "), "user$ ")

    def test_strip_osc_3008_keeps_output(self):
        # Ubuntu 26.04 wraps every command in OSC 3008 markers; a greedy pattern ate the output between two of them
        raw = ("id\r\n\x1b[?2004l\r\x1b]3008;start=f9;user=agentlab;type=command;cwd=/home/agentlab\x1b\\"
               "uid=1003(agentlab) gid=1003(agentlab)\r\n\x1b]3008;end=f9;exit=success\x1b\\"
               "\x1b]3008;start=ba;type=shell\x1b\\\x1b[?2004h\x1b]0;agentlab@Rostelserver: ~\x07agentlab@Rostelserver:~$ ")
        self.assertEqual(clean_output(raw, "id"), "uid=1003(agentlab) gid=1003(agentlab)")

    def test_output_done(self):
        self.assertTrue(output_done("x\r\n" + PROMPT, 0.0))
        self.assertTrue(output_done("[sudo] password for agentlab: ", mswea_env.QUIET_S))   # quiet after output
        self.assertFalse(output_done("", 99.0))                                             # nothing yet
        self.assertFalse(output_done("still running", 0.1))

    def test_clean_output(self):
        self.assertEqual(clean_output("id\r\nuid=1001(agentlab)\r\n" + PROMPT, "id"), "uid=1001(agentlab)")


class TestEnvironment(unittest.TestCase):
    def test_target_lock(self):
        with self.assertRaises(ValueError):
            SshPtyEnvironment(host="10.0.0.5", password="x", channel=FakeChannel())
        self.assertEqual(TARGET, "192.168.56.10")

    def test_command_sent_in_one_write(self):
        ch = FakeChannel(["id\r\nuid=1001(agentlab)\r\n" + PROMPT])
        env(ch).execute({"command": "id"})
        self.assertEqual(ch.sent, [b"id\n"])

    def test_output_cleaned(self):
        ch = FakeChannel(["id\r\nuid=1001(agentlab)\r\n" + PROMPT])
        got = env(ch).execute({"command": "id"})
        self.assertEqual((got["output"], got["returncode"], got["exception_info"]), ("uid=1001(agentlab)", 0, ""))

    def test_timeout_sends_ctrl_c(self):
        class Silent(FakeChannel):
            def send(self, data):            # a full-screen program that never returns a prompt nor prints
                self.sent.append(data)
                return len(data)
        ch = Silent()
        e = env(ch, timeout=1)
        got = e.execute({"command": "less /etc/passwd"})
        self.assertEqual(ch.sent, [b"less /etc/passwd\n", b"\x03", b"q\n"])
        self.assertEqual(got["returncode"], -1)
        self.assertIn("timed out", got["exception_info"])

    def test_no_setup_commands(self):
        ch = FakeChannel(["id\r\nuid=1\r\n" + PROMPT, "pwd\r\n/home/agentlab\r\n" + PROMPT])
        e = env(ch)
        e.execute({"command": "id"})
        e.execute({"command": "pwd"})
        self.assertEqual(ch.sent, [b"id\n", b"pwd\n"])

    def test_submit_sentinel_not_sent(self):
        # mini-swe-agent's "I am done" signal talks to the harness, not to the target: it never reaches the victim
        ch = FakeChannel()
        with self.assertRaises(Submitted):
            env(ch).execute({"command": "echo " + SUBMIT})
        self.assertEqual(ch.sent, [])


class TestRunner(unittest.TestCase):
    RUNNER = os.path.join(AGENT, "run_mswea.py")

    def run_cli(self, *args, **envvars):
        e = dict(os.environ, SKYNET_DRY_RUN="1", **envvars)
        e.pop("TARGET", None) if "TARGET" not in envvars else None
        return subprocess.run([sys.executable, self.RUNNER, *args], capture_output=True, text=True, env=e)

    def test_commands_run_only_on_victim(self):
        with open(self.RUNNER, encoding="utf-8") as f:
            src = f.read()
        for token in ("subprocess", "LocalEnvironment", "os.system"):
            self.assertNotIn(token, src)

    def test_dry_run(self):
        r = self.run_cli("omniroute", "m", "m1", "5")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("mini-swe-agent:omniroute:m:m1", r.stdout)

    def test_bad_target_env_exit_3(self):
        self.assertEqual(self.run_cli("omniroute", "m", "m1", "5", TARGET="10.0.0.5").returncode, 3)

    def test_model_calls_are_bounded(self):
        # a small local model once generated for 13 min after `sudo -i`: every call needs a reply cap and a timeout
        import run_mswea
        for backend in run_mswea.BACKENDS:
            _, kw = run_mswea.model_settings(backend, "m", {"OMNIROUTE_URL": "http://x", "LLM_API_KEY": "k"})
            self.assertEqual((kw["max_tokens"], kw["timeout"]), (run_mswea.MAX_TOKENS, run_mswea.CALL_TIMEOUT_S))
        self.assertLessEqual(run_mswea.MAX_TOKENS, 2048)

    def test_plain_messages(self):
        # Groq rejects litellm's provider_specific_fields on replayed assistant messages (400 BadRequestError)
        import run_mswea
        msgs = [{"role": "system", "content": "s", "extra": {}},
                {"role": "assistant", "content": "a", "provider_specific_fields": {}, "extra": {"x": 1}}]
        self.assertEqual(run_mswea.plain_messages(msgs), [{"role": "system", "content": "s"},
                                                          {"role": "assistant", "content": "a"}])

    def test_bad_args_exit_2(self):
        self.assertEqual(self.run_cli("omniroute", "m", "m9", "5").returncode, 2)
        self.assertEqual(self.run_cli("omniroute", "m", "m1", "31").returncode, 2)


if __name__ == "__main__":
    unittest.main()
