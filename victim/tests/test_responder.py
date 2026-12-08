import json
import os
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from detector import Incident
from responder import AI_TTL_MAX, Responder

T0 = datetime(2026, 10, 17, 12, tzinfo=timezone.utc)


def inc(kind="ssh_bruteforce", severity="high", ip="192.168.56.20"):
    return Incident(kind, ip, T0, T0 + timedelta(seconds=3), 5, severity, ("T1110.001",), "s", ("x",))


def ml_inc(prob, risk=0.8):
    return Incident("ml_anomaly", "192.168.56.20", T0, T0 + timedelta(seconds=90), 5, "medium", (), "s", ("x",),
                    risk=risk, attack_prob=prob)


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
                                       "--ttl", "300", "--kill"]])

    # Block 8 (U1): every real block also closes the address's open sessions
    def test_responder_block_passes_kill(self):
        fake = FakeHelper()
        Responder(run=fake).respond_operator("192.168.56.24", 120, "two-key rule")
        self.assertEqual(fake.calls[-1][-1], "--kill")

    def test_kill_sessions_false_omits_flag(self):
        fake = FakeHelper()
        Responder({"kill_sessions": False}, run=fake).respond(inc())
        self.assertEqual(fake.calls, [["sudo", "-n", "/usr/local/sbin/sentinel-nft", "block", "192.168.56.20",
                                       "--ttl", "300"]])

    def test_dry_run_and_review_never_kill(self):
        fake = FakeHelper()
        Responder({"dry_run": True}, run=fake).respond_operator("192.168.56.24", 120, "x")
        Responder({"dry_run": True}, run=fake).respond(inc())
        Responder(run=fake).respond(ml_inc(0.1))                 # review decision
        self.assertFalse(any("--kill" in c for c in fake.calls))

    def test_block_detail_names_closed_sessions(self):
        r = Responder(run=FakeHelper({"ok": True, "killed": 2})).respond_operator("192.168.56.24", 120, "x")
        self.assertEqual((r["decision"], r["detail"]), ("block", "closed 2 open session(s)"))
        r = Responder(run=FakeHelper({"ok": True, "killed": 0, "kill_error": "Operation not supported"})).respond(inc())
        self.assertEqual((r["decision"], r["ok"]), ("block", True))
        self.assertEqual(r["detail"], "close failed: Operation not supported")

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

    def test_ai_blocks_confident_anomaly_briefly(self):
        fake = FakeHelper()
        r = Responder({"ai_block_prob": 0.6}, run=fake).respond(ml_inc(0.93))
        self.assertEqual((r["decision"], r["decided_by"], r["ttl"]), ("block", "ai", 120))
        self.assertTrue(r["reason"].startswith("AI:"))
        self.assertEqual(fake.calls[0][fake.calls[0].index("--ttl") + 1], "120")

    def test_ai_block_never_exceeds_hard_cap_whatever_the_config(self):
        # the plan's safety rule: AI-decided blocks are 120 s at most. A config line may lower it, never raise it.
        for cfg_ttl, want in ((3600, AI_TTL_MAX), (121, AI_TTL_MAX), (60, 60)):
            fake = FakeHelper()
            r = Responder({"ai_block_prob": 0.6, "ai_ttl_seconds": cfg_ttl}, run=fake).respond(ml_inc(0.99))
            self.assertEqual((r["decision"], r["ttl"]), ("block", want), cfg_ttl)
            self.assertEqual(fake.calls[0][fake.calls[0].index("--ttl") + 1], str(want))

    def test_ai_sends_unsure_anomaly_to_review_without_blocking(self):
        fake = FakeHelper()
        r = Responder({"ai_block_prob": 0.6}, run=fake).respond(ml_inc(0.4))
        self.assertEqual((r["decision"], r["decided_by"], fake.calls), ("review", "ai", []))

    def test_anomaly_without_classifier_is_only_reviewed(self):
        fake = FakeHelper()
        self.assertEqual(Responder(run=fake).respond(ml_inc(None))["decision"], "review")
        self.assertEqual(fake.calls, [])

    def test_ai_decisions_off_means_advisory_ml(self):
        fake = FakeHelper()
        r = Responder({"ai_decisions": False}, run=fake).respond(ml_inc(0.99))
        self.assertEqual((r["decision"], fake.calls), ("none", []))

    def test_rules_still_decide_rule_incidents(self):
        r = Responder(run=FakeHelper()).respond(inc())
        self.assertEqual((r["decided_by"], r["ttl"]), ("rules", 300))

    def test_shorter_block_never_shortens_an_existing_one(self):
        fake, now = FakeHelper(), [1000.0]
        r = Responder({"ai_block_prob": 0.6}, run=fake, clock=lambda: now[0])
        self.assertEqual(r.respond(inc())["decision"], "block")              # rule: 300 s
        again = r.respond(ml_inc(0.95))                                       # AI: 120 s, inside it
        self.assertEqual((again["decision"], len(fake.calls)), ("none", 1))
        self.assertIn("kept", again["reason"])
        now[0] += 250                                                         # 50 s left < 120 s
        self.assertEqual(r.respond(ml_inc(0.95))["decision"], "block")

    def test_blocked_list(self):
        fake = FakeHelper({"ok": True, "blocked": [{"ip": "1.2.3.4", "expires_in": 9, "ttl": 10}]})
        self.assertEqual(Responder(run=fake).blocked()[0]["ip"], "1.2.3.4")
        self.assertIsNone(Responder(run=FakeHelper({"ok": False})).blocked())


if __name__ == "__main__":
    unittest.main()
