#!/usr/bin/env python3
"""
tailer.py — follow a log file and yield complete lines.

Survives log rotation (ADR-4: inode tracking):
  * rename + recreate (logrotate default): drain the old file, then reopen the new one
  * copytruncate (file shrinks in place):  seek back to the start
Only complete (newline-terminated) lines are yielded; a partial trailing line is
held until its newline arrives.

Library:  Tailer(path, from_start=False).read_available() -> list[str]
          Tailer(path).follow()                            -> blocking generator
CLI:      python3 victim/tailer.py /var/log/auth.log [--from-start]
"""

import argparse
import os
import sys
import time

POLL_SEC = 0.5
ROTATE_GRACE_READS = 20     # after a rename, keep draining the old file this many reads: the writer (rsyslog)
                            # keeps appending to it until logrotate's postrotate HUP reopens the log


class Tailer:
    def __init__(self, path, from_start=False, poll=POLL_SEC):
        self.path = path
        self.poll = poll
        self._fh = None
        self._buf = ""
        self._old = None            # (handle, partial line, reads left) of the file renamed away
        self._open(from_start)

    def _open(self, from_start):
        self._fh = open(self.path, "r", encoding="utf-8", errors="replace")
        if not from_start:
            self._fh.seek(0, os.SEEK_END)

    @staticmethod
    def _split(buf, data):
        *lines, buf = (buf + data).split("\n")
        return [l.rstrip("\r") for l in lines], buf

    def _drain(self):
        """Read everything currently available from the open handle."""
        data = self._fh.read()
        if not data:
            return []
        lines, self._buf = self._split(self._buf, data)
        return lines

    def _drain_old(self):
        """Lines still written to the rotated-away file (audit 2026-12-09: they used to be lost)."""
        if self._old is None:
            return []
        fh, buf, left = self._old
        lines, buf = self._split(buf, fh.read())
        if left <= 1:
            fh.close()
            if buf:
                lines.append(buf.rstrip("\r"))     # the writer has moved on: its last line is complete
            self._old = None
        else:
            self._old = (fh, buf, left - 1)
        return lines

    def read_available(self):
        """Non-blocking: return new complete lines, handling rotation/truncation."""
        lines = self._drain_old() + self._drain()

        try:
            disk = os.stat(self.path)
        except FileNotFoundError:
            return lines  # mid-rotation: new file not created yet

        mine = os.fstat(self._fh.fileno())
        if disk.st_ino != mine.st_ino or disk.st_dev != mine.st_dev:
            # rotated: keep the old handle a little longer, switch to the new file
            lines += self._drain()
            if self._old is not None:
                self._old[0].close()
            self._old = (self._fh, self._buf, ROTATE_GRACE_READS)
            self._buf = ""
            self._open(from_start=True)
            lines += self._drain()
        elif disk.st_size < self._fh.tell():
            # copytruncate: same inode, file shrank
            self._buf = ""
            self._fh.seek(0)
            lines += self._drain()
        return lines

    def follow(self):
        """Blocking generator of new lines."""
        try:
            while True:
                lines = self.read_available()
                for line in lines:
                    yield line
                if not lines:
                    time.sleep(self.poll)
        finally:
            self.close()

    def close(self):
        if self._fh and not self._fh.closed:
            self._fh.close()
        if self._old is not None:
            self._old[0].close()
            self._old = None


def main():
    ap = argparse.ArgumentParser(description="Follow a log file.")
    ap.add_argument("path")
    ap.add_argument("--from-start", action="store_true", help="read existing content first")
    args = ap.parse_args()
    try:
        for line in Tailer(args.path, from_start=args.from_start).follow():
            print(line, flush=True)
    except FileNotFoundError:
        sys.exit(f"[ERROR] Log file not found: {args.path}")
    except PermissionError:
        sys.exit(f"[ERROR] Cannot read {args.path} — try sudo")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
