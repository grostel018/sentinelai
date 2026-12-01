"""deploy/manifest.py: the SHA-256 manifest the deploy compares on the desktop and the victim."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(REPO, "deploy", "manifest.py")
sys.path.insert(0, os.path.join(REPO, "deploy"))

import manifest  # noqa: E402


class ManifestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _write(self, rel, data):
        path = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def test_hash_is_sha256_of_bytes(self):
        self._write("d/a.txt", b"abc")
        self.assertEqual(manifest.build_manifest(self.tmp, ["d/a.txt"]),
                         {"d/a.txt": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"})

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            manifest.build_manifest(self.tmp, ["nope"])

    def test_compare_statuses(self):
        local = {"a": "1", "b": "2", "c": "3"}
        remote = {"a": "1", "b": "9", "d": "4"}
        self.assertEqual(manifest.compare(local, remote),
                         [("a", "equal"), ("b", "changed"), ("c", "missing"), ("d", "extra")])

    def _cli_compare(self, local, remote):
        lp = self._write("l.json", json.dumps(local).encode())
        rp = self._write("r.json", json.dumps(remote).encode())
        return subprocess.run([sys.executable, SCRIPT, "compare", lp, rp], capture_output=True, text=True)

    def test_cli_compare_exit_1_on_difference(self):
        r = self._cli_compare({"a": "1", "b": "2"}, {"a": "1", "b": "3"})
        self.assertEqual(r.returncode, 1)
        self.assertIn("changed b", r.stdout)
        self.assertIn("2 files: 1 equal, 1 changed, 0 missing, 0 extra", r.stdout)

    def test_cli_compare_exit_0_when_equal(self):
        r = self._cli_compare({"a": "1"}, {"a": "1"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("1 files: 1 equal, 0 changed, 0 missing, 0 extra", r.stdout)

    def test_cli_hash_reads_paths_from_stdin(self):
        self._write("x.py", b"abc")
        r = subprocess.run([sys.executable, SCRIPT, "hash", self.tmp], input="x.py\n",
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["x.py"][:8], "ba7816bf")

    def test_find_crlf_flags_shell_scripts_only(self):
        self._write("x.sh", b"echo hi\r\n")
        self._write("data.txt", b"line\r\n")
        self._write("s/record-shell", b"#!/bin/bash\recho\n")
        self._write("tool", b"#!/usr/bin/env python3\r\nprint(1)\n")
        self._write("ok.sh", b"echo ok\n")
        found = manifest.find_crlf(self.tmp, ["x.sh", "data.txt", "s/record-shell", "tool", "ok.sh"])
        self.assertEqual(sorted(found), ["s/record-shell", "tool", "x.sh"])

    def test_cli_crlf_exit_1_on_hit(self):
        self._write("x.sh", b"echo hi\r\n")
        r = subprocess.run([sys.executable, SCRIPT, "crlf", self.tmp], input="x.sh\n",
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("x.sh", r.stdout)


if __name__ == "__main__":
    unittest.main()
