"""deploy/lab_check.py: one line per lab check, non-zero exit when the lab is not ready (self-review I21)."""
import io
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stdout

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "deploy"))

import lab_check as lc  # noqa: E402

RUNNING = ('"Rostelserver" {62f7602c-cab1-42b6-97fc-70afcd9c6755}\n'
           '"kali-linux-2026.2-virtualbox-amd64" {e7aff680-294a-46b8-8744-57732aaaaad2}\n')
HEAD = "a" * 40
CHECK_NAMES = ["vms", "ssh_victim", "ssh_kali", "clock_victim", "clock_kali", "nft_helper", "nft_table",
               "capture", "capture_conf", "nft_helper_md5", "inet_diag_destroy", "deployed", "sentinel",
               "disk_victim"]


class PureChecksTest(unittest.TestCase):
    def test_vms_check_both_running(self):
        self.assertIs(lc.vms_check(RUNNING).ok, True)

    def test_vms_check_missing_kali_fails(self):
        c = lc.vms_check(RUNNING.splitlines()[0])
        self.assertIs(c.ok, False)
        self.assertIn("kali-linux-2026.2-virtualbox-amd64", c.detail)

    def test_skew_check_ok_under_limit(self):
        c = lc.skew_check("clock_victim", 100.0, 100.6, 100.2)
        self.assertIs(c.ok, True)
        self.assertIn("+0.50", c.detail)

    def test_skew_check_fails_over_limit(self):
        c = lc.skew_check("clock_victim", 100.0, 102.0, 100.2, fix="sudo chronyc makestep")
        self.assertIs(c.ok, False)
        self.assertIn("sudo chronyc makestep", c.detail)

    def test_nft_check_present_ok(self):
        self.assertIs(lc.nft_check(True, "table ip filter\ntable inet sentinel\n").ok, True)

    def test_nft_check_absent_while_stopped_ok(self):
        c = lc.nft_check(False, "table ip filter\n")
        self.assertIs(c.ok, True)
        self.assertIn("created when sentinel starts", c.detail)

    def test_nft_check_absent_while_running_fails(self):
        self.assertIs(lc.nft_check(True, "table ip filter\n").ok, False)

    def test_helper_check_ok_when_list_works(self):
        self.assertIs(lc.helper_check(0, '{"ok": true, "action": "list", "blocked": []}', "").ok, True)

    def test_helper_check_ok_when_table_not_set_up_yet(self):
        # After a cold boot the table is absent until sentinel starts; the helper still ran as root.
        out = '{"ok": false, "error": "nft", "detail": "Error: No such file or directory\\nlist set inet sentinel"}'
        c = lc.helper_check(3, out, "")
        self.assertIs(c.ok, True)
        self.assertIn("table not set up yet", c.detail)

    def test_helper_check_sudo_refused_fails(self):
        c = lc.helper_check(1, "", "sudo: a password is required\n")
        self.assertIs(c.ok, False)
        self.assertIn("install-enforcer.sh", c.detail)

    def test_md5_check_mismatch_fails(self):
        self.assertIs(lc.md5_check("capture", "a" * 32, "b" * 32).ok, False)
        self.assertIs(lc.md5_check("capture", "a" * 32, "a" * 32).ok, True)

    def _deployed(self, commit=HEAD, dirty="no"):
        return f"commit={commit}\ndirty={dirty}\nmodel_sha256=x\nfiles=3\ndeployed_at=2026-12-02T00:00:00Z\n"

    # Block 8: the installed root helper must be the tested one (it now closes sessions), and the kernel must
    # support closing them
    def test_lab_check_flags_stale_nft_helper(self):
        c = lc.md5_check("nft_helper_md5", "a" * 32, "b" * 32, fix=lc.DEPLOY_FIX)
        self.assertIs(c.ok, False)
        self.assertIn("bash deploy/deploy-victim.sh", c.detail)
        self.assertIs(lc.md5_check("nft_helper_md5", "a" * 32, "a" * 32, fix=lc.DEPLOY_FIX).ok, True)

    def test_inet_diag_destroy_check(self):
        self.assertIs(lc.diag_destroy_check("1\n").ok, True)
        bad = lc.diag_destroy_check("0\n")
        self.assertIs(bad.ok, False)
        self.assertIn("CONFIG_INET_DIAG_DESTROY", bad.detail)

    def test_deployed_check_ok(self):
        self.assertIs(lc.deployed_check(self._deployed(), HEAD).ok, True)

    def test_deployed_check_old_commit_fails(self):
        c = lc.deployed_check(self._deployed(commit="b" * 40), HEAD)
        self.assertIs(c.ok, False)
        self.assertIn("bash deploy/deploy-victim.sh", c.detail)

    def test_deployed_check_dirty_fails(self):
        self.assertIs(lc.deployed_check(self._deployed(dirty="yes"), HEAD).ok, False)

    def test_deployed_check_missing_file_fails(self):
        self.assertIs(lc.deployed_check("", HEAD).ok, False)

    def test_disk_check_low_fails(self):
        self.assertIs(lc.disk_check(500_000_000).ok, False)
        self.assertIs(lc.disk_check(3_000_000_000).ok, True)

    def test_format_line_prefixes(self):
        self.assertTrue(lc.format_line(lc.Check("vms", True, "x")).startswith("OK   vms"))
        self.assertTrue(lc.format_line(lc.Check("vms", False, "x")).startswith("FAIL vms"))
        self.assertTrue(lc.format_line(lc.Check("vms", None, "x")).startswith("INFO vms"))


class MainTest(unittest.TestCase):
    def test_main_reports_every_check_when_ssh_fails(self):
        def fake_run(cmd, **kwargs):
            if cmd[0] == "ssh":
                return subprocess.CompletedProcess(cmd, 255, "", "ssh: connect to host: Connection timed out\n")
            if "rev-parse" in cmd:
                return subprocess.CompletedProcess(cmd, 0, HEAD + "\n", "")
            return subprocess.CompletedProcess(cmd, 0, RUNNING, "")

        out = io.StringIO()
        with redirect_stdout(out):
            rc = lc.main([], run=fake_run)
        lines = out.getvalue().splitlines()
        self.assertEqual(rc, 1)
        self.assertEqual([line.split()[1] for line in lines], CHECK_NAMES)
        capture = next(line for line in lines if line.split()[1] == "capture")
        self.assertIn("ssh failed", capture)
        self.assertTrue(lines[0].startswith("OK   vms"))

    def test_hung_ssh_marks_host_down_after_one_timeout(self):
        # Connected but the command hangs (overloaded VM): one 15 s wait per host, not one per check,
        # and every later line says ssh failed instead of giving wrong repair advice.
        calls = []

        def fake_run(cmd, **kwargs):
            if cmd[0] == "ssh":
                calls.append(cmd[-2])
                raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 15))
            if "rev-parse" in cmd:
                return subprocess.CompletedProcess(cmd, 0, HEAD + "\n", "")
            return subprocess.CompletedProcess(cmd, 0, RUNNING, "")

        out = io.StringIO()
        with redirect_stdout(out):
            rc = lc.main([], run=fake_run)
        lines = out.getvalue().splitlines()
        self.assertEqual(rc, 1)
        self.assertEqual(sorted(calls), sorted([lc.VICTIM, lc.KALI]))
        for line in lines[1:]:
            self.assertIn("ssh failed", line)
            self.assertIn("timed out", line)

    def test_unexpected_remote_output_gives_fail_lines_not_a_crash(self):
        def fake_run(cmd, **kwargs):
            if cmd[0] == "ssh":
                return subprocess.CompletedProcess(cmd, 0, "Welcome to the lab!\n", "")
            if "rev-parse" in cmd:
                return subprocess.CompletedProcess(cmd, 0, HEAD + "\n", "")
            return subprocess.CompletedProcess(cmd, 0, RUNNING, "")

        out = io.StringIO()
        with redirect_stdout(out):
            rc = lc.main([], run=fake_run)
        lines = out.getvalue().splitlines()
        self.assertEqual(rc, 1)
        self.assertEqual([line.split()[1] for line in lines], CHECK_NAMES)
        by_name = {line.split()[1]: line for line in lines}
        self.assertTrue(by_name["clock_victim"].startswith("FAIL"))
        self.assertIn("unexpected output", by_name["clock_victim"])
        self.assertTrue(by_name["disk_victim"].startswith("FAIL"))


if __name__ == "__main__":
    unittest.main()
