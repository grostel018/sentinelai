"""Block 8 T1: attacker/use_src.sh gives each attack run its own Kali source address."""

import os
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "..", "attacker", "use_src.sh")
LINUX = sys.platform.startswith("linux") and shutil.which("bash")


@unittest.skipUnless(LINUX, "needs bash")
class UseSrcTest(unittest.TestCase):
    def run_src(self, *args):
        env = dict(os.environ, SKYNET_DRY_RUN="1")
        return subprocess.run(["bash", SCRIPT, *args], env=env, capture_output=True, text=True, timeout=20)

    def test_use_src_dry_run(self):
        r = self.run_src("192.168.56.33")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ip route replace 192.168.56.10/32", r.stdout)
        self.assertIn("src 192.168.56.33", r.stdout)

    def test_use_src_reset_dry_run(self):
        r = self.run_src("reset")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ip route del 192.168.56.10/32", r.stdout)

    def test_use_src_refuses_outside_range(self):
        for addr in ("192.168.56.10", "192.168.56.1", "192.168.56.50", "10.0.0.5", "192.168.56.019", "x"):
            self.assertEqual(self.run_src(addr).returncode, 3, addr)


if __name__ == "__main__":
    unittest.main()
