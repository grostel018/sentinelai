"""Tests for victim/session_capture/record-shell (the sshd ForceCommand wrapper).

They run the real wrapper with bash and util-linux `script`, so they only run on Linux
(the victim VM via bash deploy/deploy-victim.sh). On Windows they are skipped.
"""

import glob
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(__file__)
WRAPPER = os.path.join(HERE, "..", "session_capture", "record-shell")
sys.path.insert(0, os.path.join(HERE, ".."))
from sessions import parse_exec  # noqa: E402
CONN = "192.168.56.20 5555 192.168.56.10 22"

LINUX = sys.platform.startswith("linux") and shutil.which("bash") and shutil.which("script")


def run_exec(tmp, command, conn=CONN):
    env = dict(os.environ, SSH_ORIGINAL_COMMAND=command, SSH_CONNECTION=conn, SKYNET_SESSION_DIR=tmp)
    return subprocess.run(["bash", WRAPPER], env=env, capture_output=True, text=True, timeout=20)


def read_jsonl(path, finished_only=True):
    """Raw exec log lines. Each command writes a start line (t_end null) and, when it ends, a full line."""
    with open(path) as f:
        rows = [json.loads(line) for line in f if line.strip()]
    return [r for r in rows if r.get("t_end") is not None] if finished_only else rows


@unittest.skipUnless(LINUX, "needs Linux with bash and util-linux script")
class ExecModeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_exec_mode_logs_and_preserves_exit(self):
        r = run_exec(self.tmp, "exit 7")
        self.assertEqual(r.returncode, 7)
        logs = glob.glob(os.path.join(self.tmp, "*.exec.jsonl"))
        self.assertEqual(len(logs), 1)
        (line,) = read_jsonl(logs[0])
        self.assertEqual(line["cmd"], "exit 7")
        self.assertEqual(line["exit"], 7)
        self.assertGreaterEqual(line["t_end"], line["t_start"])

    def test_meta_written(self):
        run_exec(self.tmp, "true")
        metas = glob.glob(os.path.join(self.tmp, "*.meta.json"))
        self.assertEqual(len(metas), 1)
        with open(metas[0]) as f:
            meta = json.load(f)
        self.assertEqual(meta["src_ip"], "192.168.56.20")
        self.assertEqual(meta["src_port"], 5555)
        self.assertEqual(meta["mode"], "exec")
        self.assertTrue(meta["user"])
        self.assertTrue(meta["session_id"])
        self.assertIsInstance(meta["started_epoch"], float)

    def test_channels_of_one_connection_share_a_session(self):
        run_exec(self.tmp, "true")
        run_exec(self.tmp, "echo two")
        logs = glob.glob(os.path.join(self.tmp, "*.exec.jsonl"))
        self.assertEqual(len(logs), 1)
        self.assertEqual([l["cmd"] for l in read_jsonl(logs[0])], ["true", "echo two"])
        self.assertEqual(len(glob.glob(os.path.join(self.tmp, "*.meta.json"))), 1)

    def test_other_connection_is_another_session(self):
        run_exec(self.tmp, "true")
        run_exec(self.tmp, "true", conn="192.168.56.20 6666 192.168.56.10 22")
        self.assertEqual(len(glob.glob(os.path.join(self.tmp, "*.exec.jsonl"))), 2)

    def test_stdout_and_stderr_reach_the_client_untouched(self):
        r = run_exec(self.tmp, "echo out; echo err >&2")
        self.assertEqual(r.stdout, "out\n")
        self.assertEqual(r.stderr, "err\n")

    def test_command_with_quotes_is_logged_exactly(self):
        cmd = """echo "a'b" | grep -c '"'"""
        run_exec(self.tmp, cmd)
        (log,) = glob.glob(os.path.join(self.tmp, "*.exec.jsonl"))
        self.assertEqual(read_jsonl(log)[0]["cmd"], cmd)

    def test_bait_file_is_loaded_for_exec_commands(self):
        bait = os.path.join(self.tmp, "bait.sh")
        with open(bait, "w") as f:
            f.write("hello_bait() { echo BAITED; }\n")
        env = dict(os.environ, SSH_ORIGINAL_COMMAND="hello_bait", SSH_CONNECTION=CONN,
                   SKYNET_SESSION_DIR=self.tmp, SKYNET_BAIT_FILE=bait)
        r = subprocess.run(["bash", WRAPPER], env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(r.stdout, "BAITED\n")

    def test_start_line_written_before_the_command_runs(self):
        run_exec(self.tmp, "echo hi")
        (log,) = glob.glob(os.path.join(self.tmp, "*.exec.jsonl"))
        start, end = read_jsonl(log, finished_only=False)
        self.assertIsNone(start["t_end"])
        self.assertEqual((start["cmd"], start["t_start"]), (end["cmd"], end["t_start"]))

    def test_killed_command_is_still_logged(self):
        # seen live: a command cut off by a disconnect (SIGHUP) left no trace at all
        env = dict(os.environ, SSH_ORIGINAL_COMMAND="sleep 30", SSH_CONNECTION=CONN, SKYNET_SESSION_DIR=self.tmp)
        p = subprocess.Popen(["bash", WRAPPER], env=env, start_new_session=True,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.0)
        os.killpg(p.pid, signal.SIGHUP)
        p.wait(timeout=10)
        (log,) = glob.glob(os.path.join(self.tmp, "*.exec.jsonl"))
        with open(log) as f:
            s = parse_exec({"started_epoch": 0.0}, f.read().splitlines())
        self.assertEqual([c.text for c in s.commands], ["sleep 30"])
        self.assertIsNone(s.commands[0].output_end)

    def test_missing_session_dir_still_runs_command(self):
        r = run_exec(os.path.join(self.tmp, "does-not-exist"), "echo still")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "still\n")


@unittest.skipUnless(LINUX, "needs Linux with bash and util-linux script")
class PtyModeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _drain(self, fd, seconds):
        import select
        end = time.time() + seconds
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                try:
                    os.read(fd, 4096)
                except OSError:
                    return

    def test_interactive_login_is_recorded_with_timing(self):
        import pty
        env = dict(os.environ, SSH_CONNECTION=CONN, SKYNET_SESSION_DIR=self.tmp, SHELL="/bin/bash",
                   HOME=self.tmp)
        env.pop("SSH_ORIGINAL_COMMAND", None)
        pid, fd = pty.fork()
        if pid == 0:
            os.execvpe("bash", ["bash", WRAPPER], env)
        self._drain(fd, 1.0)
        for ch in "echo hi\r":
            os.write(fd, ch.encode())
            time.sleep(0.05)
        self._drain(fd, 0.5)
        os.write(fd, b"exit\r")
        self._drain(fd, 1.0)
        os.waitpid(pid, 0)

        (meta_path,) = glob.glob(os.path.join(self.tmp, "*.meta.json"))
        with open(meta_path) as f:
            meta = json.load(f)
        self.assertEqual(meta["mode"], "pty")
        base = meta_path[: -len(".meta.json")]
        for ext in (".in", ".out", ".tm"):
            self.assertTrue(os.path.exists(base + ext), ext)
        with open(base + ".tm") as f:
            kinds = [line.split(" ", 1)[0] for line in f]
        self.assertGreaterEqual(kinds.count("I"), len("echo hi\r"))

    def test_typed_session_files_grow_before_exit(self):
        # script without -f buffers everything until the shell exits (self-review A3): the follower
        # would see a typed session only after it ended.
        import pty
        env = dict(os.environ, SSH_CONNECTION=CONN, SKYNET_SESSION_DIR=self.tmp, SHELL="/bin/bash",
                   HOME=self.tmp)
        env.pop("SSH_ORIGINAL_COMMAND", None)
        pid, fd = pty.fork()
        if pid == 0:
            os.execvpe("bash", ["bash", WRAPPER], env)
        try:
            self._drain(fd, 1.0)
            for ch in "echo hi\r":
                os.write(fd, ch.encode())
                time.sleep(0.05)
            self._drain(fd, 1.0)
            (meta_path,) = glob.glob(os.path.join(self.tmp, "*.meta.json"))
            base = meta_path[: -len(".meta.json")]
            sizes = {ext: os.path.getsize(base + ext) for ext in (".in", ".out", ".tm")}
            for ext, size in sizes.items():
                self.assertGreater(size, 0, f"{ext} still empty while the session is open: {sizes}")
        finally:
            os.write(fd, b"exit\r")
            self._drain(fd, 1.0)
            os.waitpid(pid, 0)
        self.assertIn("O", kinds)


if __name__ == "__main__":
    unittest.main()
