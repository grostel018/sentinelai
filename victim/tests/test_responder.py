import json
import os
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from detector import Incident
from responder import Responder

T0 = datetime(2026, 10, 17, 12, tzinfo=timezone.utc)


def inc(kind="ssh_bruteforce", severity="high", ip="192.168.56.20"):
    return Incident(kind, ip, T0, T0 + timedelta(seconds=3), 5, severity, ("T1110.001",), "s", ("x",))


class FakeHelper:
    def __init__(self, reply=None, exc=None):
        self.calls, self.reply, self.exc = [], reply, exc

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        if self.exc:
            raise self.exc
        reply = self.reply if self.reply is not None else {"ok": True}
        out = reply if isinstance(reply, str) else json.dumps(reply)
        return subprocess.CompletedProcess(argv, 0, out + "\n", "")


class ResponderTest(unittest.TestCase):
    def test_bruteforce_is_blocked_through_helper(self):
        fake = FakeHelper()
        r = Responder(run=fake).respond(inc())
        self.assertEqual((r["decision"], r["ttl"], r["ok"]), ("block", 300, True))
        self.assertEqual(fake.calls, [["sudo", "-n", "/usr/local/sbin/sentinel-nft", "block", "192.168.56.20",
                                       "--ttl", "300"]])

    def test_correlated_incident_blocks_longer(self):
        self.assertEqual(Responder(run=FakeHelper()).respond(inc("recon_and_bruteforce", "critical"))["ttl"], 900)

    def test_web_recon_alone_is_only_monitored(self):
        fake = FakeHelper()
        r = Responder(run=fake).respond(inc("web_recon", "low"))
        self.assertEqual((r["decision"], fake.calls), ("none", []))

    def test_dry_run_and_disabled_never_touch_firewall(self):
        for cfg in ({"dry_run": True}, {"enabled": False}):
            fake = FakeHelper()
            Responder(cfg, run=fake).respond(inc())
            self.assertEqual(fake.calls, [], cfg)

    def test_helper_refusal_is_reported_not_raised(self):
        fake = FakeHelper({"ok": False, "error": "refused", "detail": "192.168.56.1 is whitelisted"})
        r = Responder(run=fake).respond(inc(ip="192.168.56.1"))
        self.assertEqual((r["decision"], r["ok"]), ("block_failed", False))
        self.assertIn("whitelisted", r["detail"])

    def test_helper_crash_or_garbage_is_reported_not_raised(self):
        for fake in (FakeHelper(exc=FileNotFoundError("sudo")), FakeHelper(exc=subprocess.TimeoutExpired("x", 10)),
                     FakeHelper("sudo: a password is required")):
            r = Responder(run=fake).respond(inc())
            self.assertEqual(r["decision"], "block_failed")

    def test_blocked_list(self):
        fake = FakeHelper({"ok": True, "blocked": [{"ip": "1.2.3.4", "expires_in": 9, "ttl": 10}]})
        self.assertEqual(Responder(run=fake).blocked()[0]["ip"], "1.2.3.4")
        self.assertIsNone(Responder(run=FakeHelper({"ok": False})).blocked())


if __name__ == "__main__":
    unittest.main()
