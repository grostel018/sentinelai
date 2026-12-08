"""Block 8 T7: deploy/demo-shots.sh drives the five video shots of docs/story.md."""

import os
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "..", "deploy", "demo-shots.sh")
LINUX = sys.platform.startswith("linux") and shutil.which("bash")


@unittest.skipUnless(LINUX, "needs bash")
class DemoShotsTest(unittest.TestCase):
    def test_demo_shots_dry_run_lists_five_shots(self):
        r = subprocess.run(["bash", SCRIPT, "--dry-run"], capture_output=True, text=True, timeout=30,
                           stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0, r.stderr)
        for n in range(1, 6):
            self.assertIn(f"Shot {n}", r.stdout)
        self.assertNotIn("Shot 6", r.stdout)
        self.assertIn("deploy/lab-check.sh", r.stdout)
        self.assertIn("use_src.sh 192.168.56.30", r.stdout)       # the human types from .30
        self.assertIn("use_src.sh 192.168.56.38", r.stdout)       # the bot runs from .38


if __name__ == "__main__":
    unittest.main()
