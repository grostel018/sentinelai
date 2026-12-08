"""Block 6 T1: sshd logins from auth.log, the ground truth a recording must match (self-review audit 5, A5)."""
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
import db
from detector import Detector
from parser import parse_line
from sentinel import Pipeline, backfill_logins, load_config

ACCEPTED = ("2026-12-08T10:00:00.250000+00:00 Rostelserver sshd-session[2044]: "
            "Accepted password for intruder from 192.168.56.20 port 40312 ssh2")
T0 = 1796724000.25          # 2026-12-08T10:00:00.25Z


class ParserPortTest(unittest.TestCase):
    def test_accepted_line_keeps_port(self):
        e = parse_line(ACCEPTED)
        self.assertEqual((e.user, e.src_ip, e.src_port), ("intruder", "192.168.56.20", 40312))

    def test_publickey_line_keeps_port(self):
        e = parse_line(ACCEPTED.replace("password", "publickey").replace(" ssh2", " ssh2: ED25519 SHA256:abc"))
        self.assertEqual(e.src_port, 40312)

    def test_failed_line_has_no_port(self):
        e = parse_line(ACCEPTED.replace("Accepted", "Failed"))
        self.assertIsNone(e.src_port)

    def test_username_cannot_spoof_port(self):
        e = parse_line(ACCEPTED.replace("for intruder", "for x from 6.6.6.6 port 1 ssh2"))
        self.assertEqual((e.src_ip, e.src_port), ("192.168.56.20", 40312))


class LoginTableTest(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect()
        db.insert_login(self.conn, T0, "intruder", "192.168.56.20", 40312)

    def find(self, started, user="intruder", ip="192.168.56.20", port=40312):
        return db.find_login(self.conn, user, ip, port, started)

    def test_window_edges(self):
        self.assertIsNotNone(self.find(T0 - 5.0))          # recorder clock up to 5 s ahead of sshd's
        self.assertIsNone(self.find(T0 - 5.01))
        self.assertIsNotNone(self.find(T0 + 3600.0))       # an exec connection's first command can come late
        self.assertIsNone(self.find(T0 + 3600.01))

    def test_every_field_must_match(self):
        self.assertIsNone(self.find(T0 + 1, user="deploy"))
        self.assertIsNone(self.find(T0 + 1, ip="192.168.56.99"))
        self.assertIsNone(self.find(T0 + 1, port=40313))

    def test_nearest_login_wins(self):
        db.insert_login(self.conn, T0 + 3000, "intruder", "192.168.56.20", 40312)    # port reused later
        self.assertEqual(self.find(T0 + 3001)["ts_epoch"], T0 + 3000)      # both in the window: the nearer one

    def test_duplicate_ignored(self):
        db.insert_login(self.conn, T0, "intruder", "192.168.56.20", 40312)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM logins").fetchone()[0], 1)


class PipelineLoginTest(unittest.TestCase):
    def test_accepted_event_stored_as_login(self):
        conn = db.connect()
        Pipeline(conn, Detector(load_config()["detector"])).feed_line(ACCEPTED)
        row = conn.execute("SELECT * FROM logins").fetchone()
        self.assertEqual((row["user"], row["src_ip"], row["src_port"]), ("intruder", "192.168.56.20", 40312))
        self.assertAlmostEqual(row["ts_epoch"], T0, places=3)

    def test_backfill_reads_existing_auth_log(self):
        conn = db.connect()
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False, encoding="utf-8") as f:
            f.write(ACCEPTED + "\n")
            f.write(ACCEPTED.replace("Accepted", "Failed") + "\n")
            f.write(ACCEPTED.replace("40312", "40400").replace("10:00:00", "10:05:00") + "\n")
        try:
            self.assertEqual(backfill_logins(conn, f.name), 2)
            self.assertEqual(backfill_logins(conn, f.name), 2)          # twice: still two rows
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM logins").fetchone()[0], 2)
        finally:
            os.unlink(f.name)

    def test_backfill_missing_file_is_zero(self):
        self.assertEqual(backfill_logins(db.connect(), os.path.join(HERE, "no-such-auth.log")), 0)


if __name__ == "__main__":
    unittest.main()
