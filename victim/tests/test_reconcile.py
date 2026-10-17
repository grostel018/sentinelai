import os
import sys
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
import db
from reconcile import reconcile
from responder import Responder

NOW = 1_000_000.0


class FakeResponder(Responder):
    """Responder whose firewall is an in-memory dict ip -> seconds left."""

    def __init__(self, live=None, cfg=None, readable=True):
        super().__init__(cfg)
        self.live = dict(live or {})
        self.readable = readable
        self.blocked_calls = []

    def setup(self):
        return {"ok": True}

    def blocked(self):
        if not self.readable:
            return None
        return [{"ip": ip, "expires_in": left, "ttl": left} for ip, left in self.live.items()]

    def block(self, ip, ttl):
        self.blocked_calls.append((ip, ttl))
        self.live[ip] = ttl
        return {"ok": True}


def action(conn, ip, at, ttl, decision="block", ok=True):
    db.insert_action(conn, None, {"ip": ip, "decision": decision, "ttl": ttl, "ok": ok,
                                  "reason": "r", "detail": None}, at)


class ReconcileTest(unittest.TestCase):
    def test_lost_block_is_restored_with_remaining_time(self):
        conn = db.connect()
        action(conn, "203.0.113.7", NOW - 100, 300)          # 200 s should remain
        r = FakeResponder()
        s = reconcile(conn, r, NOW)
        self.assertEqual((s["restored"], r.blocked_calls), (["203.0.113.7"], [("203.0.113.7", 200)]))
        self.assertEqual(db.list_actions(conn)[0]["decision"], "restored")

    def test_present_block_is_left_alone(self):
        conn = db.connect()
        action(conn, "203.0.113.7", NOW - 100, 300)
        r = FakeResponder({"203.0.113.7": 200})
        s = reconcile(conn, r, NOW)
        self.assertEqual((s["restored"], s["adopted"], r.blocked_calls), ([], [], []))

    def test_expired_or_nearly_expired_blocks_are_not_restored(self):
        conn = db.connect()
        action(conn, "203.0.113.7", NOW - 400, 300)          # expired
        action(conn, "198.51.100.9", NOW - 295, 300)         # 5 s left, below minimum
        r = FakeResponder()
        self.assertEqual((reconcile(conn, r, NOW)["restored"], r.blocked_calls), ([], []))

    def test_unknown_firewall_block_is_adopted_not_removed(self):
        conn = db.connect()
        r = FakeResponder({"198.51.100.9": 50})
        s = reconcile(conn, r, NOW)
        self.assertEqual((s["adopted"], r.live), (["198.51.100.9"], {"198.51.100.9": 50}))
        self.assertEqual(db.list_actions(conn)[0]["decision"], "adopted")

    def test_failed_blocks_are_not_restored(self):
        conn = db.connect()
        action(conn, "192.168.56.1", NOW - 10, 300, decision="block_failed", ok=False)
        r = FakeResponder()
        self.assertEqual(reconcile(conn, r, NOW)["restored"], [])

    def test_restore_is_capped_at_helper_maximum(self):
        conn = db.connect()
        action(conn, "203.0.113.7", NOW, 9000)
        r = FakeResponder()
        reconcile(conn, r, NOW)
        self.assertEqual(r.blocked_calls, [("203.0.113.7", 3600)])

    def test_unreadable_firewall_is_reported(self):
        s = reconcile(db.connect(), FakeResponder(readable=False), NOW)
        self.assertEqual(s["error"], "could not read the firewall")

    def test_dry_run_touches_nothing(self):
        conn = db.connect()
        action(conn, "203.0.113.7", NOW - 100, 300)
        r = FakeResponder(cfg={"dry_run": True})
        self.assertEqual((reconcile(conn, r, NOW)["restored"], r.blocked_calls), ([], []))

    def test_running_twice_is_stable(self):
        conn = db.connect()
        action(conn, "203.0.113.7", NOW - 100, 300)
        r = FakeResponder()
        reconcile(conn, r, NOW)
        s = reconcile(conn, r, NOW + 1)
        self.assertEqual((s["restored"], s["adopted"]), ([], []))


if __name__ == "__main__":
    unittest.main()
