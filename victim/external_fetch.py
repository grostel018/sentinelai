"""
external_fetch.py — read ONE member of a huge remote zip with HTTP range requests (Block 4).

The Zenodo Cowrie set (record 21260400) ships its event logs as one 19.4 GB zip. Zenodo answers range requests,
so we read the zip's directory (a few MB at the end), then stream a single daily member through, keeping only the
`cowrie.command.input` lines. Nothing large is stored. Never point this at transferred_files.zip (malware).

    python victim/external_fetch.py list
    python victim/external_fetch.py get <member> data/raw/cowrie/<member>.cmd.jsonl.gz

Stdlib only.
"""

import argparse
import gzip
import io
import sys
import time
import urllib.request
import zipfile

ZENODO_COWRIE = "https://zenodo.org/records/21260400/files/data_all.zip?download=1"
READ_AHEAD = 1 << 20            # bytes per range request (1 MiB)
KEEP = "cowrie.command.input"
RETRIES = 3


class RangeFile(io.RawIOBase):
    """A seekable, read-only file whose bytes come from fetch(start, end) (end inclusive), with read-ahead."""

    def __init__(self, fetch, size, read_ahead=READ_AHEAD):
        super().__init__()
        self._fetch, self._size, self._ra = fetch, size, read_ahead
        self._pos, self._buf_start, self._buf = 0, 0, b""

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._pos, io.SEEK_END: self._size}[whence]
        self._pos = max(0, base + offset)
        return self._pos

    def readinto(self, b):
        want = len(b)
        if want == 0 or self._pos >= self._size:
            return 0
        end_buf = self._buf_start + len(self._buf)
        if not (self._buf_start <= self._pos < end_buf):
            end = min(self._size, self._pos + max(want, self._ra)) - 1
            self._buf, self._buf_start = self._fetch(self._pos, end), self._pos
            if not self._buf:
                return 0
        off = self._pos - self._buf_start
        chunk = self._buf[off:off + want]
        b[:len(chunk)] = chunk
        self._pos += len(chunk)
        return len(chunk)


def http_fetcher(url, timeout=60):
    """(fetch, size) for a URL whose server answers Range requests; size from the Content-Range of a 1-byte probe."""
    def fetch(start, end):
        req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{end}"})
        for attempt in range(RETRIES):
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    return r.read()
            except OSError:
                if attempt == RETRIES - 1:
                    raise
                time.sleep(2 * (attempt + 1))

    req = urllib.request.Request(url, headers={"Range": "bytes=0-0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        content_range = r.headers.get("Content-Range", "")
    if "/" not in content_range:
        raise RuntimeError(f"{url}: server ignored the Range header (no Content-Range)")
    return fetch, int(content_range.rsplit("/", 1)[1])


def list_members(f):
    """[(name, compressed size, size)] from the zip directory only."""
    with zipfile.ZipFile(f) as z:
        return [(i.filename, i.compress_size, i.file_size) for i in z.infolist()]


def stream_command_lines(f, member, out_path):
    """Stream one member (gunzipped too if it is .gz), keep the cowrie.command.input lines in a gzip file.
    Returns (lines read, lines kept)."""
    read = kept = 0
    with zipfile.ZipFile(f) as z, z.open(member) as raw, gzip.open(out_path, "wt", encoding="utf-8") as out:
        src = gzip.GzipFile(fileobj=raw) if member.endswith(".gz") else raw
        for line in io.TextIOWrapper(src, encoding="utf-8", errors="replace"):
            read += 1
            if KEEP in line:
                out.write(line if line.endswith("\n") else line + "\n")
                kept += 1
    return read, kept


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", default=ZENODO_COWRIE)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    g = sub.add_parser("get")
    g.add_argument("member")
    g.add_argument("out")
    a = p.parse_args(argv)
    if "transferred_files" in a.url:
        p.error("refusing transferred_files.zip: it holds malware samples")
    fetch, size = http_fetcher(a.url)
    f = io.BufferedReader(RangeFile(fetch, size), buffer_size=READ_AHEAD)
    if a.cmd == "list":
        for name, csize, usize in list_members(f):
            print(f"{csize:>14,}  {usize:>14,}  {name}")
        return 0
    t0 = time.time()
    read, kept = stream_command_lines(f, a.member, a.out)
    print(f"{a.member}: {read:,} lines read, {kept:,} {KEEP} kept -> {a.out} ({time.time() - t0:.0f} s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
