import os
import sys
import unittest
from collections import Counter
from datetime import timedelta

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from parser import parse_line, parse_nginx_line
from events import HTTP_REQUEST, NGINX

LOGS = os.path.join(HERE, "..", "logs")


def read(name):
    with open(os.path.join(LOGS, name), encoding="utf-8") as f:
        return [l for l in f.read().splitlines() if l]


class NginxParserTest(unittest.TestCase):
    def test_200(self):
        e = parse_line(read("recon-01.log")[0])
        self.assertEqual((e.source, e.event_type, e.src_ip, e.method, e.path, e.status, e.user_agent),
                         (NGINX, HTTP_REQUEST, "192.168.56.20", "GET", "/", 200, "curl/8.21.0"))
        self.assertEqual(e.ts.utcoffset(), timedelta(hours=3))
        self.assertEqual((e.ts.year, e.ts.month, e.ts.day, e.ts.hour), (2026, 9, 30, 21))

    def test_404(self):
        e = parse_line(read("recon-01.log")[1])
        self.assertEqual((e.status, e.path), (404, "/doesnotexist"))

    def test_recon_log_status_counts(self):
        events = [parse_line(l) for l in read("recon-01.log")]
        self.assertNotIn(None, events)
        self.assertEqual(Counter(e.status for e in events), Counter({200: 2, 404: 9}))
        self.assertEqual(Counter(e.user_agent.split("/")[0] for e in events), Counter({"gobuster": 9, "curl": 2}))

    def test_other_status_405(self):
        e = parse_line(read("nginx-other-01.log")[1])
        self.assertEqual((e.method, e.path, e.status, e.src_ip), ("POST", "/", 405, "192.168.56.1"))

    def test_head_zero_bytes_and_query_string(self):
        lines = read("nginx-other-01.log")
        self.assertEqual(parse_line(lines[2]).method, "HEAD")
        self.assertEqual(parse_line(lines[3]).path, "/x%20y?a=1")

    def test_malformed_request_still_yields_event(self):
        e = parse_line(read("nginx-other-01.log")[5])
        self.assertEqual((e.status, e.method, e.path, e.user_agent), (400, None, None, None))

    def test_escaped_quotes_in_user_agent(self):
        e = parse_line(read("nginx-other-01.log")[6])
        expected = 'evil' + chr(92) + 'x22 200 5 ' + chr(92) + 'x22x'  # nginx keeps its own escape literally
        self.assertEqual((e.status, e.user_agent), (200, expected))

    def test_all_fixture_lines_parse(self):
        for name in ("recon-01.log", "nginx-other-01.log"):
            for l in read(name):
                self.assertIsNotNone(parse_line(l), l)

    def test_ssh_and_noise_lines_are_not_http(self):
        for l in read("ssh-bruteforce-01.log"):
            e = parse_line(l)
            self.assertTrue(e is None or e.source != NGINX, l)

    def test_garbage_returns_none(self):
        for bad in ("", "garbage",
                    '999.1.1.1 - - [10/Oct/2026:20:00:06 +0300] "GET / HTTP/1.1" 200 5 "-" "x"',
                    '1.2.3.4 - - [10/Foo/2026:20:00:06 +0300] "GET / HTTP/1.1" 200 5 "-" "x"',
                    '1.2.3.4 - - [31/Feb/2026:20:00:06 +0300] "GET / HTTP/1.1" 200 5 "-" "x"',
                    '1.2.3.4 - - [10/Oct/2026:20:00:06 +0300] "GET / HTTP/1.1" 20 5 "-" "x"'):
            self.assertIsNone(parse_nginx_line(bad), bad)


if __name__ == "__main__":
    unittest.main()
