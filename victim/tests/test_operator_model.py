import json
import os
import sys
import tomllib
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from operator_features import COMMAND_TIMING_FEATURES, FEATURE_NAMES, floor_times, session_features
from operator_model import OperatorModel, belief_timeline, timing_timeline
from sessions import CLASSES, Command, Session

FIXTURE = os.path.join(HERE, "data", "operator_model_fixture.json")
CONFIG = os.path.join(HERE, "..", "config.toml")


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

    def _with_threshold(self, threshold):
        return OperatorModel({**self.m.doc, "threshold": threshold})

    def test_candidate_set_confident_automation(self):
        m = self._with_threshold(0.9)
        p = {"script": 0.05, "human": 0.02, "ai_agent": 0.93}
        self.assertAlmostEqual(m.p_automation(p), 0.98)
        self.assertEqual(m.candidate_set(p, 0.95), frozenset({"script", "ai_agent"}) | (set(CLASSES) - m.modelled))

    def test_candidate_set_below_threshold_keeps_human(self):
        m = self._with_threshold(0.9)
        p = {"script": 0.04, "human": 0.11, "ai_agent": 0.85}      # p_automation 0.89 < 0.9
        self.assertIn("human", m.candidate_set(p))
        self.assertIn("ai_agent", m.candidate_set(p))              # argmax class stays

    def test_threshold_null_never_rules_out_human(self):
        m = self._with_threshold(None)
        self.assertIsNone(m.threshold)
        self.assertIn("human", m.candidate_set({"script": 0.0, "human": 0.0, "ai_agent": 1.0}, 1.0))

    def test_belief_timeline_has_no_bait(self):
        s = session(4)
        tl = belief_timeline(s, self.m)
        self.assertEqual(len(tl), 4)
        for k, b in enumerate(tl, start=1):
            self.assertEqual(b, self.m.predict_proba(session_features(s, [], upto=k)))
            self.assertAlmostEqual(sum(b.values()), 1.0, places=9)

    def test_timeline_one_step_per_command(self):
        self.assertEqual(len(belief_timeline(session(4), self.m)), 4)
        self.assertEqual(len(belief_timeline(session(0), self.m)), 1)     # pre-command belief still exists

    def test_candidate_set_nonempty(self):
        for p in ({c: 0.25 for c in CLASSES}, {"script": 0.0, "human": 0.0, "ai_agent": 1.0},
                  self.m.predict_proba(session_features(session(), []))):
            self.assertTrue(self.m.candidate_set(p))

    def test_unmodelled_class_always_in_set(self):
        # a class the model never saw cannot be ruled out (Block 3 rule, kept in v3)
        doc = json.loads(json.dumps(self.m.doc))
        mod = doc["model"]
        keep = [i for i, c in enumerate(mod["labels"]) if c != "human"]
        for key in ("labels", "prior", "mean", "var"):
            mod[key] = [mod[key][i] for i in keep]
        doc["threshold"] = 0.5
        m = OperatorModel(doc)
        self.assertEqual(set(CLASSES) - m.modelled, {"human"})
        self.assertIn("human", m.candidate_set({"script": 0.0, "human": 0.0, "ai_agent": 1.0}, 1.0))
        self.assertIn("human", m.candidate_set({k: 1 / 3 for k in CLASSES}, 1.0))

    def test_v1_model_refused(self):
        with self.assertRaisesRegex(ValueError, "operator_train"):
            OperatorModel({**self.m.doc, "version": 1})

    def test_refuses_version_2(self):
        with self.assertRaisesRegex(ValueError, "need 4"):
            OperatorModel({**self.m.doc, "version": 2})

    def test_refuses_version_3(self):
        # v3 has no timing key (Block 6, P6): it would block every person who pastes (A7)
        doc = {k: v for k, v in self.m.doc.items() if k != "timing"}
        with self.assertRaisesRegex(ValueError, "need 4.*operator_train"):
            OperatorModel({**doc, "version": 3})

    # Two-key rule (Block 6, P6): human is ruled out only if the full model AND the typing-free timing key agree
    AUTO = {"script": 0.03, "human": 0.02, "ai_agent": 0.95}

    def test_two_key_keeps_human_when_timing_key_low(self):
        m = self._with_threshold(0.5)
        cset, why = m.explain_set(self.AUTO, 0.40)
        self.assertIn("human", cset)
        self.assertIn("ai_agent", cset)
        self.assertIn("timing key 0.40 < 0.90", why)

    def test_two_key_rules_out_human_when_both_high(self):
        m = self._with_threshold(0.5)
        cset, why = m.explain_set(self.AUTO, 0.95)
        self.assertEqual(cset, frozenset({"script", "ai_agent"}))
        self.assertIn("both keys", why)

    def test_full_key_low_keeps_human(self):
        m = self._with_threshold(0.5)
        cset, why = m.explain_set({"script": 0.1, "human": 0.6, "ai_agent": 0.3}, 1.0)
        self.assertIn("human", cset)
        self.assertIn("full model 0.40 < 0.50", why)

    def test_unknown_timing_key_keeps_human(self):
        self.assertIn("human", self._with_threshold(0.5).candidate_set(self.AUTO))

    def test_null_timing_threshold_never_rules_out_human(self):
        doc = json.loads(json.dumps(self.m.doc))
        doc["timing"]["threshold"] = None
        doc["threshold"] = 0.5
        self.assertIn("human", OperatorModel(doc).candidate_set(self.AUTO, 1.0))

    def test_timing_parity_with_desktop(self):
        with open(FIXTURE, encoding="utf-8") as f:
            rows = json.load(f)["timing_expected"]
        self.assertGreaterEqual(len(rows), 10)
        self.assertEqual(self.m.timing["features"], list(COMMAND_TIMING_FEATURES))
        for r in rows:
            got = self.m.timing_proba(dict(zip(COMMAND_TIMING_FEATURES, r["x"])))
            for c, want in zip(CLASSES, r["p"]):
                self.assertAlmostEqual(got[c], want, delta=1e-9)

    def test_timing_timeline_uses_floored_times(self):
        s = session(4)
        tl = timing_timeline(s, self.m)
        self.assertEqual(len(tl), 4)
        fs = floor_times(s, self.m.timing["time_resolution"])
        for k, p in enumerate(tl, start=1):
            want = self.m.timing_proba(session_features(fs, [], upto=k))
            self.assertAlmostEqual(p, want["script"] + want["ai_agent"], places=12)

    def test_old_label_refused(self):
        doc = json.loads(json.dumps(self.m.doc))
        doc["model"]["labels"][0] = "owner"
        with self.assertRaisesRegex(ValueError, "owner"):
            OperatorModel(doc)

    def test_config_has_no_bait_lr(self):
        with open(CONFIG, "rb") as f:
            self.assertNotIn("bait_lr", tomllib.load(f)["operator"])


if __name__ == "__main__":
    unittest.main()
