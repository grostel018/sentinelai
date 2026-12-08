"""Block 8 T7: deploy/lab_clock.py sets the victim's clock from the desktop (it has no internet NTP), then Kali
re-syncs from the victim. The step is relative to the victim's own clock, so ssh login time does not matter."""

import os
import subprocess
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "deploy"))

import lab_clock  # noqa: E402


class LabClockTest(unittest.TestCase):
    def test_step_cmd_subtracts_skew(self):
        cmd = lab_clock.step_cmd(-11438.32)
        self.assertIn("time.time() - -11438.320", cmd)
        self.assertTrue(cmd.startswith("sudo -n python3 -c"))

    def test_main_steps_victim_then_resyncs_kali(self):
        state = {"victim": 1000.0 - 3.5}          # victim 3.5 s behind the desktop clock (fixed at 1000)
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            if "date +%s.%N" in cmd[-1]:
                return subprocess.CompletedProcess(cmd, 0, f"{state['victim']:.3f}\n", "")
            if "python3 -c" in cmd[-1]:
                state["victim"] = 1000.0
            return subprocess.CompletedProcess(cmd, 0, "", "")

        rc = lab_clock.main([], run=fake_run, clock=lambda: 1000.0, sleep=lambda s: None)
        self.assertEqual(rc, 0)
        remote = [c[-1] for c in calls]
        self.assertTrue(any("python3 -c" in r and "- -3.500" in r for r in remote))
        self.assertIn("sudo -n systemctl restart systemd-timesyncd", remote[-1])

    def test_main_leaves_a_good_clock_alone(self):
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            if "date +%s.%N" in cmd[-1]:
                return subprocess.CompletedProcess(cmd, 0, "1000.050\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        self.assertEqual(lab_clock.main([], run=fake_run, clock=lambda: 1000.0, sleep=lambda s: None), 0)
        self.assertFalse(any("python3 -c" in c[-1] for c in calls))


if __name__ == "__main__":
    unittest.main()
