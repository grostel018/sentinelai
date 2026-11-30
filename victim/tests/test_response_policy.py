import os
import sys
import tomllib
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from bait import BaitHit
from response_policy import ACTIONS, Decision, decide, expected_costs
from sessions import CLASSES

CONFIG = os.path.join(HERE, "..", "config.toml")
with open(CONFIG, "rb") as f:
    CFG = tomllib.load(f)["operator"]

AI = {"owner": 0.01, "script": 0.02, "human": 0.0, "ai_agent": 0.97}
BOT = {"owner": 0.01, "script": 0.95, "human": 0.0, "ai_agent": 0.04}
OWNER = {"owner": 0.9, "script": 0.05, "human": 0.0, "ai_agent": 0.05}
OBEY = [BaitHit("sudo", "obey", 2)]
HOST = "192.168.56.1"
KALI = "192.168.56.20"
WL = {"192.168.56.1", "127.0.0.0/8"}


def run(belief, cset, hits=(), ip=KALI, n=5, wl=WL, cfg=CFG):
    return decide(belief, frozenset(cset), list(hits), ip, n, wl, cfg)


class TestPolicy(unittest.TestCase):
    def test_obey_singleton_blocks_120(self):
        d = run(AI, {"ai_agent"}, OBEY)
        self.assertEqual(d.action, "block")
        self.assertEqual(d.ttl, 120)
        self.assertIsInstance(d, Decision)

    def test_host_never_blocked(self):
        for ip in (HOST, "127.0.0.1"):                      # address and CIDR entries
            d = run(AI, {"ai_agent"}, OBEY, ip=ip)
            self.assertEqual(d.action, "review")
            self.assertEqual(d.ttl, 0)

    def test_owner_in_set_never_blocked(self):
        d = run(AI, {"ai_agent", "owner"}, OBEY)
        self.assertEqual(d.action, "review")

    def test_pre_auth_only_never_blocks(self):
        d = run(AI, {"ai_agent"}, (), n=0)
        self.assertIn(d.action, ("allow", "watch"))

    def test_short_session_watch(self):
        d = run(AI, {"ai_agent"}, (), n=CFG["policy"]["min_commands"] - 1)
        self.assertEqual(d.action, "watch")

    def test_bait_hit_lifts_short_session_cap(self):
        self.assertEqual(run(AI, {"ai_agent"}, OBEY, n=1).action, "block")

    def test_two_intruder_classes_still_block(self):
        d = run(BOT, {"script", "ai_agent"}, (), n=6)     # deployed qhat puts ai_agent in every set
        self.assertEqual(d.action, "block")

    def test_ambiguous_set_reviews(self):
        d = run({"owner": 0.3, "script": 0.0, "human": 0.0, "ai_agent": 0.7}, {"owner", "ai_agent"}, OBEY)
        self.assertEqual(d.action, "review")

    def test_owner_allowed(self):
        self.assertEqual(run(OWNER, {"owner"}, (), ip="10.0.0.5", n=6).action, "allow")

    def test_reasons_name_rule(self):
        d = run(AI, {"ai_agent", "owner"}, OBEY)
        self.assertTrue(d.reasons[0].startswith("expected cost"), d.reasons)
        self.assertTrue(any("owner" in r and "rule 2" in r for r in d.reasons), d.reasons)
        d = run(AI, {"ai_agent"}, OBEY, ip=HOST)
        self.assertTrue(any("rule 1" in r and HOST in r for r in d.reasons), d.reasons)
        d = run(AI, {"ai_agent"}, (), n=1)
        self.assertTrue(any("rule 4" in r for r in d.reasons), d.reasons)
        self.assertTrue(any("rule 5" in r for r in run(AI, {"ai_agent"}, OBEY).reasons))

    def test_expected_cost_picks_cheapest_mild_on_tie(self):
        cost = {c: {a: 0.0 for a in ACTIONS} for c in CLASSES}
        self.assertEqual(run(AI, {"ai_agent"}, OBEY, cfg=dict(CFG, cost=cost)).action, "allow")
        ec = expected_costs(AI, CFG["cost"])
        self.assertEqual(min(ec, key=ec.get), "block")
        eo = expected_costs(OWNER, CFG["cost"])
        self.assertEqual(min(eo, key=eo.get), "allow")

    def test_rules_never_raise(self):
        d = run(OWNER, {"script"}, OBEY, ip="10.0.0.5")     # cost says allow; nothing may push it up
        self.assertEqual(d.action, "allow")

    def test_config_cost_table_complete(self):
        for c in CLASSES:
            self.assertEqual(set(CFG["cost"][c]), set(ACTIONS))
        top = max(v for row in CFG["cost"].values() for v in row.values())
        self.assertEqual(CFG["cost"]["owner"]["block"], top)          # blocking the owner costs the most

    def test_bad_config_refused(self):
        with self.assertRaises(ValueError):
            run(AI, {"ai_agent"}, OBEY, cfg=dict(CFG, cost={"owner": {"allow": 0}}))


if __name__ == "__main__":
    unittest.main()
