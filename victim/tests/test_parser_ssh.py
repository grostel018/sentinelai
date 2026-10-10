import os
import sys
import unittest
from collections import Counter
from datetime import timedelta

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from parser import parse_line, parse_ssh_line
from events import SSH_AUTH_FAIL, SSH_INVALID_USER, SSH_LOGIN_OK

LOGS = os.path.join(HERE, "..", "logs")


def read(name):
    with open(os.path.join(LOGS, name), encoding="utf-8") as f:
        return f.read().splitlines()


class SshParserTest(unittest.TestCase):
    def test_failed_password(self):
        e = parse_line("2026-10-03T12:50:59.789567+03:00 Rostelserver sshd-session[2041]: "
                       "Failed password for testuser from 192.168.56.20 port 34040 ssh2")
        self.assertEqual((e.event_type, e.user, e.src_ip, e.host),
                         (SSH_AUTH_FAIL, "testuser", "192.168.56.20", "Rostelserver"))
        self.assertEqual(e.ts.utcoffset(), timedelta(hours=3))

    def test_accepted_password(self):
        e = parse_line("2026-10-03T12:50:58.108592+03:00 Rostelserver sshd-session[2044]: "
                       "Accepted password for testuser from 192.168.56.20 port 34062 ssh2")
        self.assertEqual((e.event_type, e.user, e.src_ip), (SSH_LOGIN_OK, "testuser", "192.168.56.20"))

    def test_invalid_user_attempt_gives_invalid_then_fail(self):
        types = [getattr(parse_line(l), "event_type", None) for l in read("ssh-invalid-user-01.log")]
        self.assertEqual(types, [SSH_INVALID_USER, SSH_AUTH_FAIL, None] * 2 + [None])

    def test_invalid_user_fields(self):
        e = parse_line(read("ssh-invalid-user-01.log")[1])
        self.assertEqual((e.user, e.src_ip), ("nosuchuser", "192.168.56.20"))

    def test_sudo_line_mentioning_invalid_user_is_ignored(self):
        self.assertIsNone(parse_line(read("ssh-invalid-user-01.log")[-1]))

    def test_pam_failure_line_ignored_to_avoid_double_count(self):
        line = ("2026-10-03T12:50:57.979066+03:00 Rostelserver sshd-session[2041]: pam_unix(sshd:auth): "
                "authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.56.20  user=testuser")
        self.assertIsNone(parse_line(line))

    def test_bruteforce_log_counts(self):
        c = Counter(e.event_type for e in map(parse_line, read("ssh-bruteforce-01.log")) if e)
        self.assertEqual(c, Counter({SSH_AUTH_FAIL: 3, SSH_LOGIN_OK: 2}))
        fails = [e for e in map(parse_line, read("ssh-bruteforce-01.log")) if e and e.event_type == SSH_AUTH_FAIL]
        self.assertEqual({e.src_ip for e in fails}, {"192.168.56.20"})

    def test_benign_log_clean_part_has_no_failures(self):
        # benign-01.log currently also contains the Hydra run (it overlaps
        # ssh-bruteforce-01.log), so only the lines before the first attack
        # line are truly benign. Replace this once benign-01 is recaptured.
        lines = read("benign-01.log")
        first_attack = next(i for i, l in enumerate(lines) if "Failed password" in l or "authentication failure" in l)
        self.assertGreater(first_attack, 10)
        events = [e for e in map(parse_line, lines[:first_attack]) if e]
        self.assertFalse([e for e in events if e.event_type in (SSH_AUTH_FAIL, SSH_INVALID_USER)])

    def test_username_cannot_spoof_source_ip(self):
        line = ("2026-10-10T19:37:11.260779+03:00 Rostelserver sshd-session[1]: Failed password for invalid user "
                "a from 6.6.6.6 port 1 ssh2 b from 192.168.56.20 port 38932 ssh2")
        e = parse_line(line)
        self.assertEqual(e.src_ip, "192.168.56.20")
        self.assertEqual(e.user, "a from 6.6.6.6 port 1 ssh2 b")

    def test_garbage_returns_none(self):
        for bad in ("", "garbage", "Oct 10 19:43:02 host sshd-session[1]: Invalid user x from 1.2.3.4 port 1",
                    "2026-10-10T19:43:02+03:00 h sshd-session[1]: Failed password for x from not-an-ip port 1 ssh2",
                    "2026-10-10T19:43:02 h sshd-session[1]: Invalid user x from 1.2.3.4 port 1"):
            self.assertIsNone(parse_ssh_line(bad), bad)


if __name__ == "__main__":
    unittest.main()
