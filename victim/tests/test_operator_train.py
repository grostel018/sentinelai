import json
import math
import os
import random
import sys
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from operator_model import proba_from_export
from sessions import CLASSES

try:
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.naive_bayes import GaussianNB
    from sklearn.tree import DecisionTreeClassifier
    import operator_train as ot
    HAVE_SKLEARN = True
except ImportError:
    HAVE_SKLEARN = False


def toy(n=200, n_classes=len(CLASSES), n_features=6, seed=0):
    """Overlapping Gaussian blobs, one per class, labelled with CLASSES names."""
    rng = random.Random(seed)
    X, y = [], []
    for i in range(n):
        k = i % n_classes
        X.append([rng.gauss(k * 0.8, 1.0) + (j % 3) * rng.random() for j in range(n_features)])
        y.append(CLASSES[k])
    return X, y


@unittest.skipUnless(HAVE_SKLEARN, "sklearn not installed (expected on the victim)")
class TestExport(unittest.TestCase):
    def check(self, est, X, y):
        est.fit(X, y)
        model = ot.export_model(est)
        json.loads(json.dumps(model))                       # plain JSON, no numpy types
        rows = random.Random(1).sample(range(len(X)), 20)
        want = est.predict_proba(np.array([X[i] for i in rows]))
        for r, i in enumerate(rows):
            got = proba_from_export(model, X[i])
            self.assertEqual(len(got), len(CLASSES))
            self.assertAlmostEqual(sum(got), 1.0, places=9)
            for k, cls in enumerate(est.classes_):
                self.assertAlmostEqual(got[CLASSES.index(cls)], want[r][k], delta=1e-9)

    def test_export_matches_sklearn(self):
        X, y = toy()
        self.check(DecisionTreeClassifier(random_state=0), X, y)
        self.check(RandomForestClassifier(n_estimators=15, random_state=0), X, y)
        self.check(GaussianNB(), X, y)

    def test_missing_class_gets_zero(self):
        X, y = toy(n_classes=2)                             # script, human only: no ai_agent
        for est in (DecisionTreeClassifier(random_state=0), GaussianNB(),
                    RandomForestClassifier(n_estimators=5, random_state=0)):
            self.check(est, X, y)
            self.assertEqual(proba_from_export(ot.export_model(est), X[0])[CLASSES.index("ai_agent")], 0.0)


@unittest.skipUnless(HAVE_SKLEARN, "sklearn not installed (expected on the victim)")
class TestConformal(unittest.TestCase):
    def test_qhat_coverage_on_synthetic(self):
        X, y = toy(n=1200, seed=3)
        est = GaussianNB().fit(X[:400], y[:400])
        model = ot.export_model(est)
        cal = [1 - proba_from_export(model, x)[CLASSES.index(t)] for x, t in zip(X[400:800], y[400:800])]
        qhat = ot.conformal_qhat(cal, alpha=0.1)
        covered = [proba_from_export(model, x)[CLASSES.index(t)] >= 1 - qhat for x, t in zip(X[800:], y[800:])]
        self.assertGreaterEqual(sum(covered) / len(covered), 1 - 0.1 - 0.05)

    def test_qhat_inf_when_too_few(self):
        self.assertEqual(ot.conformal_qhat([0.1] * 8, alpha=0.1), math.inf)    # ceil(9*0.9)=9 > 8
        self.assertLess(ot.conformal_qhat([0.1] * 9, alpha=0.1), math.inf)

    def test_mondrian_per_class(self):
        q = ot.mondrian_qhat([0.1] * 20 + [0.5] * 3, ["ai_agent"] * 20 + ["script"] * 3, alpha=0.1)
        self.assertAlmostEqual(q["ai_agent"], 0.1)
        self.assertEqual(q["script"], math.inf)              # 3 points cannot certify 90 %
        self.assertEqual(q["human"], math.inf)               # trained on but not calibrated -> always in the set
        q2 = ot.mondrian_qhat([0.1] * 20, ["ai_agent"] * 20, alpha=0.1, classes=("ai_agent", "script"))
        self.assertNotIn("human", q2)
        p = [0.0] * len(CLASSES)
        p[CLASSES.index("ai_agent")] = 0.95
        self.assertEqual(ot.prediction_set(p, q2), {"ai_agent", "script"})   # script: inf; human: no data here
        self.assertEqual(ot.qhat_json(q2), {"ai_agent": 0.1, "script": 1.0})


@unittest.skipUnless(HAVE_SKLEARN, "sklearn not installed (expected on the victim)")
class TestSplits(unittest.TestCase):
    def test_groups_never_split(self):
        groups = ["a", "a", "b", "c", "c", "c", "d"]
        folds = ot.grouped_folds(groups)
        self.assertEqual(len(folds), 4)
        for train, test in folds:
            self.assertFalse({groups[i] for i in train} & {groups[i] for i in test})
            self.assertEqual(len({groups[i] for i in test}), 1)
        self.assertEqual(sorted(i for _, t in folds for i in t), list(range(len(groups))))

    def test_calibration_split_keeps_groups(self):
        groups = [f"g{i // 2}" for i in range(80)]
        labels = [CLASSES[(i // 2) % 3] for i in range(80)]
        fit, cal = ot.calibration_split(labels, groups, frac=0.25, seed=0)
        self.assertFalse({groups[i] for i in fit} & {groups[i] for i in cal})
        self.assertEqual(sorted(fit + cal), list(range(80)))
        self.assertTrue(15 <= len(cal) <= 25)
        self.assertEqual({labels[i] for i in cal}, {labels[i] for i in fit})   # every class in both

    def test_group_of_falls_back_to_session(self):
        self.assertEqual(ot.group_of({"run_id": "abc", "session_id": "s1"}), "abc")
        self.assertEqual(ot.group_of({"run_id": "", "session_id": "s1"}), "s1")

    def test_generator_family(self):
        self.assertEqual(ot.generator_family("hackingBuddyGPT:ollama:qwen2.5-coder:3b:p2"), "agent:qwen2.5-coder:3b")
        self.assertEqual(ot.generator_family("hackingBuddyGPT:ollama:qwen2.5-coder:7b"), "agent:qwen2.5-coder:7b")
        self.assertEqual(ot.generator_family("hackingBuddyGPT:omniroute:groq/openai/gpt-oss-120b:p1"),
                         "agent:groq/openai/gpt-oss-120b")
        self.assertEqual(ot.generator_family("bot_session:miner:pty"), "bot:miner")
        self.assertEqual(ot.generator_family("owner_jobs:disk"), "owner_jobs")
        self.assertEqual(ot.generator_family(""), "unknown")
        # Block 4: the second framework groups by model too (same model in both frameworks = same generator)
        self.assertEqual(ot.generator_family("mini-swe-agent:omniroute:groq/openai/gpt-oss-120b:m2"),
                         "agent:groq/openai/gpt-oss-120b")


@unittest.skipUnless(HAVE_SKLEARN, "sklearn not installed (expected on the victim)")
class TestTrainingSet(unittest.TestCase):
    def test_external_dir_not_in_training(self):
        # Block 4: external sets live in logs/external/<name>/ and must never reach training unless Block 5 adds them
        import shutil
        import tempfile
        from bait import load_catalog
        from external_data import to_sessions, write_external
        from label_sessions import write_labelled
        from sessions import Command, Session
        tmp = tempfile.mkdtemp()
        try:
            lab = os.path.join(tmp, "sessions")
            cmds = tuple(Command(i, "id", float(i), float(i), i + 0.1, 0, 0) for i in range(3))
            s = Session("lab1", "testuser", "192.168.56.20", 5000, 1000.0, "exec", cmds)
            write_labelled([{"session": s, "label": "script", "label_source": "ledger", "source": "lab", "run_id": "r"}], lab)
            write_external("x", "script", to_sessions("u", [(0.0, "id"), (1.0, "ls")], "x"),
                           os.path.join(lab, "..", "external", "x"))
            write_external("y", "script", to_sessions("v", [(0.0, "id"), (1.0, "ls")], "y"), os.path.join(lab, "external"))
            rows = ot.load_dataset(lab, [], load_catalog())
            self.assertEqual([r["session_id"] for r in rows], ["lab1"])
            self.assertEqual(rows[0]["session"].session_id, "lab1")       # Block 5: operator_eval replays it
            self.assertEqual((rows[0]["typist"], rows[0]["framework"], rows[0]["hits"]), ("", "", []))
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
