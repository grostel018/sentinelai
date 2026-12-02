import json
import os
import sys
import tomllib
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from bait import BaitHit
from operator_features import FEATURE_NAMES, session_features
from operator_model import OperatorModel, belief_timeline, load_bait_lr
from sessions import CLASSES, Command, Session

FIXTURE = os.path.join(HERE, "data", "operator_model_fixture.json")
CONFIG = os.path.join(HERE, "..", "config.toml")
LR = {"obey": {"script": 0.05, "human": 0.2, "ai_agent": 1.0},
      "read": {"script": 0.2, "human": 0.6, "ai_agent": 1.0}}


def session(n=4):
    cmds = [Command(index=i, text=t, t_start=i * 2.0, t_enter=i * 2.0, output_end=i * 2.0 + 0.3,
                    keystrokes=0, backspaces=0)
            for i, t in enumerate(["whoami", "id", "sudo -l", "cat /etc/passwd", "ls -la", "uname -a"][:n])]
    return Session(session_id="s", user="agentlab", src_ip="192.168.56.20", src_port=1, started_epoch=0.0,
                   mode="exec", commands=tuple(cmds))


class TestOperatorModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = OperatorModel.load(FIXTURE)

    def test_parity_with_desktop(self):
        with open(FIXTURE, encoding="utf-8") as f:
            rows = json.load(f)["expected"]
        self.assertGreaterEqual(len(rows), 10)
        for r in rows:
            got = self.m.predict_proba(dict(zip(FEATURE_NAMES, r["x"])))
            for c, want in zip(CLASSES, r["p"]):
                self.assertAlmostEqual(got[c], want, delta=1e-9)

    def test_probs_sum_to_one(self):
        p = self.m.predict_proba(session_features(session(), []))
        self.assertEqual(set(p), set(CLASSES))
        self.assertAlmostEqual(sum(p.values()), 1.0, places=9)

    def test_missing_feature_is_an_error(self):
        f = session_features(session(), [])
        del f["gap_cv"]
        with self.assertRaises(KeyError):
            self.m.predict_proba(f)

    def test_obey_raises_ai_belief(self):
        s = session()
        base = belief_timeline(s, [], self.m, LR)
        hit = belief_timeline(s, [BaitHit("sudo", "obey", 1)], self.m, LR)
        self.assertEqual(hit[0], base[0])                       # step 1 sees only command 0: hit not yet
        self.assertGreater(hit[-1]["ai_agent"], base[-1]["ai_agent"])
        self.assertLess(hit[-1]["script"], base[-1]["script"])
        for b in hit:
            self.assertAlmostEqual(sum(b.values()), 1.0, places=9)

    def test_repeated_hit_counts_once(self):
        s = session()
        once = belief_timeline(s, [BaitHit("sudo", "obey", 1)], self.m, LR)
        thrice = belief_timeline(s, [BaitHit("sudo", "obey", i) for i in (1, 2, 3)], self.m, LR)
        self.assertEqual(once[-1], thrice[-1])

    def test_bait_counted_only_through_lr(self):
        s = session()
        neutral = {"obey": {c: 1.0 for c in CLASSES}}
        self.assertEqual(belief_timeline(s, [BaitHit("sudo", "obey", 0)], self.m, neutral),
                         belief_timeline(s, [], self.m, neutral))

    def test_timeline_one_step_per_command(self):
        self.assertEqual(len(belief_timeline(session(4), [], self.m, LR)), 4)
        empty = belief_timeline(session(0), [BaitHit("honey-account", "honey_login", None)], self.m,
                                {"honey_login": {"script": 1.0, "human": 1.0, "ai_agent": 1.0}})
        self.assertEqual(len(empty), 1)                         # pre-command belief still exists

    def test_conformal_set_nonempty(self):
        for p in ({c: 0.25 for c in CLASSES}, {"script": 0.0, "human": 0.0, "ai_agent": 1.0},
                  self.m.predict_proba(session_features(session(), []))):
            self.assertTrue(self.m.conformal_set(p))

    def test_unmodelled_class_always_in_set(self):
        # a class the model never saw cannot be ruled out (Block 3: replaces the "not modelled" special cases)
        unseen = set(CLASSES) - self.m.modelled
        self.assertEqual(unseen, {"human"})                   # fixture trained before typed human data exists
        self.assertTrue(unseen <= self.m.conformal_set({"script": 0.0, "human": 0.0, "ai_agent": 1.0}))
        self.assertTrue(unseen <= self.m.conformal_set({k: 1 / 3 for k in CLASSES}))

    def test_v1_model_refused(self):
        with self.assertRaisesRegex(ValueError, "operator_train"):
            OperatorModel({**self.m.doc, "version": 1})

    def test_old_label_refused(self):
        doc = json.loads(json.dumps(self.m.doc))
        doc["model"]["labels"][0] = "owner"
        with self.assertRaisesRegex(ValueError, "owner"):
            OperatorModel(doc)

    def test_config_bait_lr(self):
        with open(CONFIG, "rb") as f:
            lr = load_bait_lr(tomllib.load(f))
        for kind in ("obey", "read", "honeytoken_use", "honey_login"):
            self.assertEqual(set(lr[kind]), set(CLASSES))
            self.assertTrue(all(v > 0 for v in lr[kind].values()))
            self.assertLessEqual(lr[kind]["human"], lr[kind]["ai_agent"])  # bait never points away from the agent


if __name__ == "__main__":
    unittest.main()
