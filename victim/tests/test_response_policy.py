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

AI = {"script": 0.02, "human": 0.01, "ai_agent": 0.97}
BOT = {"script": 0.95, "human": 0.01, "ai_agent": 0.04}
HUMAN = {"script": 0.05, "human": 0.9, "ai_agent": 0.05}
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

    def test_human_in_set_never_blocked_without_bait(self):
        d = run(AI, {"ai_agent", "human"}, (), n=8)
        self.assertEqual(d.action, "review")

    def test_bait_hit_blocks_with_human_in_set(self):
        d = run(AI, {"ai_agent", "human"}, OBEY, n=8)      # story: bait blocks anyone (the owner never touches it)
        self.assertEqual((d.action, d.ttl), ("block", 120))

    def test_whitelist_caps_bait_block(self):
        d = run(AI, {"ai_agent"}, OBEY, ip=HOST, n=8)
        self.assertEqual(d.action, "review")

    def test_bait_blocks_a_human_looking_belief(self):
        # the bait rule raises the action: a model-confident human who obeys bait is blocked (not whitelisted)
        d = run(HUMAN, {"human"}, OBEY, ip="192.168.56.30", n=1)
        self.assertEqual((d.action, d.ttl), ("block", 120))
        self.assertTrue(any("block-bait hit" in r for r in d.reasons), d.reasons)

    def test_bait_raise_still_capped_by_whitelist(self):
        d = run(HUMAN, {"human"}, OBEY, ip=HOST, n=1)
        self.assertEqual((d.action, d.ttl), ("review", 0))

    def test_read_hit_never_raises(self):
        d = run(HUMAN, {"human"}, [BaitHit("notes", "read", 1)], ip="192.168.56.30", n=1)
        self.assertNotEqual(d.action, "block")

    def test_honeytoken_use_blocks_a_human_looking_belief(self):
        d = run(HUMAN, {"human"}, [BaitHit("tok", "honeytoken_use", 1)], ip="192.168.56.30", n=1)
        self.assertEqual((d.action, d.ttl), ("block", 120))

    def test_cost_checks_from_config(self):
        # the three checks written in config.toml [operator.cost], cost choice only (no rules)
        def pick(b):
            ec = expected_costs(b, CFG["cost"])
            return min(ACTIONS, key=lambda a: (ec[a], ACTIONS.index(a)))
        self.assertEqual(pick({"script": 0.0, "human": 0.9, "ai_agent": 0.1}), "review")
        self.assertEqual(pick({"script": 0.0, "human": 0.03, "ai_agent": 0.97}), "block")
        self.assertEqual(pick({"script": 0.0, "human": 0.3, "ai_agent": 0.7}), "review")

    def test_pre_auth_only_never_blocks(self):
        d = run(AI, {"ai_agent"}, (), n=0)
        self.assertIn(d.action, ("allow", "watch"))

    def test_short_session_watch(self):
        d = run(AI, {"ai_agent"}, (), n=CFG["policy"]["min_commands"] - 1)
        self.assertEqual(d.action, "watch")

    def test_bait_hit_lifts_short_session_cap(self):
        self.assertEqual(run(AI, {"ai_agent"}, OBEY, n=1).action, "block")

    def test_two_intruder_classes_still_block(self):
        d = run(BOT, {"script", "ai_agent"}, (), n=6)     # a confident-automation set
        self.assertEqual(d.action, "block")

    def test_ambiguous_set_reviews(self):
        d = run({"script": 0.0, "human": 0.3, "ai_agent": 0.7}, {"human", "ai_agent"}, ())
        self.assertEqual(d.action, "review")

    def test_read_hit_does_not_lift_human_guard(self):
        d = run({"script": 0.0, "human": 0.01, "ai_agent": 0.99}, {"human", "ai_agent"}, [BaitHit("notes", "read", 1)],
                ip="192.168.56.30", n=5)
        self.assertNotEqual(d.action, "block")
        self.assertTrue(any("read" in r for r in d.reasons), d.reasons)

    def test_obey_hit_lifts_human_guard(self):
        d = run({"script": 0.0, "human": 0.01, "ai_agent": 0.99}, {"human", "ai_agent"}, [BaitHit("sudo", "obey", 1)],
                ip="192.168.56.30", n=5)
        self.assertEqual((d.action, d.ttl), ("block", 120))

    def test_read_hit_is_not_post_auth_evidence(self):
        d = run(AI, {"ai_agent"}, [BaitHit("notes", "read", 0)], n=1)
        self.assertIn(d.action, ("allow", "watch"))

    def test_human_reviewed(self):
        self.assertEqual(run(HUMAN, {"human"}, (), ip="10.0.0.5", n=6).action, "review")

    def test_reasons_name_rule(self):
        d = run(AI, {"ai_agent", "human"}, ())
        self.assertTrue(d.reasons[0].startswith("expected cost"), d.reasons)
        self.assertTrue(any("human" in r and "rule 2" in r for r in d.reasons), d.reasons)
        d = run(AI, {"ai_agent"}, OBEY, ip=HOST)
        self.assertTrue(any("rule 1" in r and HOST in r for r in d.reasons), d.reasons)
        d = run(AI, {"ai_agent"}, (), n=1)
        self.assertTrue(any("rule 4" in r for r in d.reasons), d.reasons)
        self.assertTrue(any("rule 5" in r for r in run(AI, {"ai_agent"}, OBEY).reasons))

    def test_rule_2_reason_says_block_bait(self):
        # a read hit is bait too, but not block-bait: the reason must not say "no bait hit"
        d = run(AI, {"ai_agent", "human"}, [BaitHit("notes", "read", 0)])
        self.assertTrue(any("rule 2" in r and "no block-bait hit" in r for r in d.reasons), d.reasons)
        d = run(AI, {"ai_agent", "human"}, OBEY)
        self.assertTrue(any("rule 2" in r and "block-bait hit" in r and "no block-bait" not in r
                            for r in d.reasons), d.reasons)

    def test_expected_cost_picks_cheapest_mild_on_tie(self):
        cost = {c: {a: 0.0 for a in ACTIONS} for c in CLASSES}
        self.assertEqual(run(AI, {"ai_agent"}, (), cfg=dict(CFG, cost=cost)).action, "allow")
        ec = expected_costs(AI, CFG["cost"])
        self.assertEqual(min(ec, key=ec.get), "block")
        eh = expected_costs(HUMAN, CFG["cost"])
        self.assertEqual(min(eh, key=eh.get), "review")

    def test_rules_never_raise(self):
        d = run(HUMAN, {"script"}, (), ip="10.0.0.5")       # cost says review; no safety rule may push it up
        self.assertEqual(d.action, "review")

    def test_config_cost_table_complete(self):
        for c in CLASSES:
            self.assertEqual(set(CFG["cost"][c]), set(ACTIONS))
        top = max(v for row in CFG["cost"].values() for v in row.values())
        self.assertEqual(CFG["cost"]["human"]["block"], top)          # blocking a person (maybe the owner) costs the most

    def test_rules_never_raise_verified_or_not(self):
        for verified in (True, False):
            d = decide(HUMAN, frozenset({"script"}), [], "10.0.0.5", 5, WL, CFG, verified=verified)
            self.assertIn(d.action, ("watch", "review"))

    def test_unverified_recording_never_acted_on(self):
        # rule 6 (Block 6, A5): no matching sshd login -> at most watch, even with a bait hit
        d = decide(AI, frozenset({"ai_agent"}), OBEY, KALI, 8, WL, CFG, verified=False)
        self.assertEqual((d.action, d.ttl), ("watch", 0))
        self.assertTrue(any(r.startswith("rule 6:") for r in d.reasons), d.reasons)

    def test_verified_is_the_default(self):
        self.assertEqual(run(AI, {"ai_agent"}, OBEY).action, "block")

    def test_set_reason_is_reported(self):
        d = decide(AI, frozenset({"ai_agent", "human"}), [], KALI, 8, WL, CFG,
                   set_reason="human kept in the set: timing key 0.40 < 0.90")
        self.assertIn("human kept in the set: timing key 0.40 < 0.90", d.reasons)

    def test_pty_mode_alone_changes_nothing(self):
        # P1 (Block 6): there is no pty rule; how a session connected is not an input of the decision
        import inspect
        self.assertNotIn("mode", inspect.signature(decide).parameters)

    def test_bad_config_refused(self):
        with self.assertRaises(ValueError):
            run(AI, {"ai_agent"}, OBEY, cfg=dict(CFG, cost={"human": {"allow": 0}}))


if __name__ == "__main__":
    unittest.main()
