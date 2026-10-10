"""End-to-end (Week 3 exit test): saved log -> Tailer -> parse_line -> Events."""
import os
import sys
import tempfile
import unittest
from collections import Counter

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from tailer import Tailer
from parser import parse_line
from events import SSH_AUTH_FAIL, SSH_INVALID_USER, SSH_LOGIN_OK, HTTP_REQUEST

LOGS = os.path.join(HERE, "..", "logs")


def replay(path):
    t = Tailer(path, from_start=True)
    try:
        return [e for e in map(parse_line, t.read_available()) if e]
    finally:
        t.close()


def counts(name):
    return Counter(e.event_type for e in replay(os.path.join(LOGS, name)))


class PipelineTest(unittest.TestCase):
    def test_bruteforce_log(self):
        self.assertEqual(counts("ssh-bruteforce-01.log"), Counter({SSH_AUTH_FAIL: 3, SSH_LOGIN_OK: 2}))

    def test_recon_log(self):
        self.assertEqual(counts("recon-01.log"), Counter({HTTP_REQUEST: 11}))

    def test_invalid_user_log(self):
        self.assertEqual(counts("ssh-invalid-user-01.log"), Counter({SSH_INVALID_USER: 2, SSH_AUTH_FAIL: 2}))

    def test_nginx_other_log(self):
        self.assertEqual(counts("nginx-other-01.log"), Counter({HTTP_REQUEST: 7}))

    def test_benign_02_typos_and_one_invalid_user(self):
        # Not a clean benign sample: it holds one invalid-user attempt and a human
        # mistyping a password (4 Failed password lines for "saitama"). The
        # "PAM 2 more authentication failures" summary line must not count.
        path = os.path.join(LOGS, "benign-02.log")
        c = counts("benign-02.log")
        self.assertEqual(c, Counter({SSH_AUTH_FAIL: 5, SSH_INVALID_USER: 1, SSH_LOGIN_OK: 2}))
        users = Counter(e.user for e in replay(path) if e.event_type == SSH_AUTH_FAIL)
        self.assertEqual(users, Counter({"saitama": 4, "test-user": 1}))

    def test_benign_03_is_clean(self):
        # The only truly benign sample: key-based logins by the lab user, no failures.
        # Note: mostly rapid automated logins, so it is a failure baseline, not a model of idle human use.
        events = replay(os.path.join(LOGS, "benign-03.log"))
        self.assertEqual(Counter(e.event_type for e in events), Counter({SSH_LOGIN_OK: 21}))

    def test_events_are_in_time_order(self):
        events = replay(os.path.join(LOGS, "ssh-bruteforce-01.log"))
        self.assertEqual([e.ts for e in events], sorted(e.ts for e in events))

    def test_live_growth_with_split_lines(self):
        """Feed the bruteforce log in awkward chunks (splitting mid-line) while tailing."""
        with open(os.path.join(LOGS, "ssh-bruteforce-01.log"), encoding="utf-8") as f:
            data = f.read()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "auth.log")
            open(path, "w").close()
            t = Tailer(path)
            events = []
            try:
                for i in range(0, len(data), 137):
                    with open(path, "a", encoding="utf-8", newline="") as f:
                        f.write(data[i:i + 137])
                    events += [e for e in map(parse_line, t.read_available()) if e]
            finally:
                t.close()
        self.assertEqual(Counter(e.event_type for e in events), Counter({SSH_AUTH_FAIL: 3, SSH_LOGIN_OK: 2}))


if __name__ == "__main__":
    unittest.main()
