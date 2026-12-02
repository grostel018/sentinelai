"""Block 4: read one member of a huge remote zip with HTTP range requests (the 19.4 GB Zenodo Cowrie archive)."""
import gzip
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import external_fetch  # noqa: E402
from external_fetch import RangeFile, list_members, stream_command_lines  # noqa: E402

EVENTS = [{"eventid": "cowrie.session.connect", "session": "a", "ts": "2026-05-01T10:00:00Z"},
          {"eventid": "cowrie.command.input", "session": "a", "ts": "2026-05-01T10:00:01Z", "input": "uname -a"},
          {"eventid": "cowrie.session.closed", "session": "a", "ts": "2026-05-01T10:00:02Z"}]
TEXT = "".join(json.dumps(e) + "\n" for e in EVENTS).encode()


def make_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("day1.json", TEXT)
        z.writestr("day2.json.gz", gzip.compress(TEXT))
        z.writestr("padding.bin", os.urandom(1_000_000), compress_type=zipfile.ZIP_STORED)
    return buf.getvalue()


class Served:
    """A remote file: answers byte ranges and counts the bytes it sent."""

    def __init__(self, data):
        self.data, self.sent = data, 0

    def __call__(self, start, end):
        chunk = self.data[start:end + 1]
        self.sent += len(chunk)
        return chunk


class TestRangeZip(unittest.TestCase):
    def setUp(self):
        self.data = make_zip()
        self.served = Served(self.data)
        self.f = RangeFile(self.served, len(self.data))
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_list_members_reads_little(self):
        names = [m[0] for m in list_members(self.f)]
        self.assertEqual(names, ["day1.json", "day2.json.gz", "padding.bin"])
        self.assertLess(self.served.sent, len(self.data) // 10)

    def check_stream(self, member):
        out = os.path.join(self.tmp, "out.jsonl.gz")
        self.assertEqual(stream_command_lines(self.f, member, out), (3, 1))
        with gzip.open(out, "rt", encoding="utf-8") as g:
            (line,) = g.read().splitlines()
        self.assertEqual(json.loads(line)["input"], "uname -a")

    def test_stream_plain(self):
        self.check_stream("day1.json")

    def test_stream_gz(self):
        self.check_stream("day2.json.gz")


class TestHttp(unittest.TestCase):
    def test_range_header(self):
        seen = []

        class Resp(io.BytesIO):
            headers = {"Content-Range": "bytes 0-0/12345"}

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=None):
            seen.append(req.get_header("Range"))
            return Resp(b"x")

        with mock.patch.object(external_fetch.urllib.request, "urlopen", fake_urlopen):
            fetch, size = external_fetch.http_fetcher("https://example.org/f.zip")
            fetch(100, 199)
        self.assertEqual(size, 12345)
        self.assertEqual(seen, ["bytes=0-0", "bytes=100-199"])


if __name__ == "__main__":
    unittest.main()
