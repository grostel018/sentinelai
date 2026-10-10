import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from tailer import Tailer


class TailerTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "auth.log")
        self.tailers = []

    def tearDown(self):
        for t in self.tailers:
            t.close()
        self.dir.cleanup()

    def write(self, text, mode="a"):
        with open(self.path, mode, encoding="utf-8", newline="") as f:
            f.write(text)

    def tailer(self, **kw):
        t = Tailer(self.path, **kw)
        self.tailers.append(t)
        return t

    def test_starts_at_end_by_default(self):
        self.write("old1\nold2\n")
        t = self.tailer()
        self.assertEqual(t.read_available(), [])
        self.write("new1\n")
        self.assertEqual(t.read_available(), ["new1"])

    def test_from_start_reads_existing(self):
        self.write("a\nb\n")
        self.assertEqual(self.tailer(from_start=True).read_available(), ["a", "b"])

    def test_partial_line_held_until_newline(self):
        self.write("")
        t = self.tailer()
        self.write("half")
        self.assertEqual(t.read_available(), [])
        self.write("-done\n")
        self.assertEqual(t.read_available(), ["half-done"])

    def test_crlf_stripped(self):
        self.write("x\r\n")
        self.assertEqual(self.tailer(from_start=True).read_available(), ["x"])

    def test_copytruncate(self):
        self.write("one\ntwo\n")
        t = self.tailer(from_start=True)
        t.read_available()
        self.write("three\n", mode="w")  # same inode, file shrank
        self.assertEqual(t.read_available(), ["three"])

    @unittest.skipIf(sys.platform == "win32", "Windows cannot rename an open file; run on the Linux VM")
    def test_rename_rotation_drains_old_then_follows_new(self):
        self.write("a\n")
        t = self.tailer(from_start=True)
        self.assertEqual(t.read_available(), ["a"])
        self.write("b-before-rotate\n")           # written but not yet read
        os.rename(self.path, self.path + ".1")    # logrotate
        self.write("c-new-file\n", mode="w")      # fresh file, new inode
        self.assertEqual(t.read_available(), ["b-before-rotate", "c-new-file"])
        self.write("d\n")
        self.assertEqual(t.read_available(), ["d"])

    @unittest.skipIf(sys.platform == "win32", "Windows cannot rename an open file; run on the Linux VM")
    def test_missing_file_mid_rotation(self):
        self.write("a\n")
        t = self.tailer(from_start=True)
        t.read_available()
        os.rename(self.path, self.path + ".1")
        self.assertEqual(t.read_available(), [])  # no crash while path absent
        self.write("b\n", mode="w")
        self.assertEqual(t.read_available(), ["b"])


if __name__ == "__main__":
    unittest.main()
