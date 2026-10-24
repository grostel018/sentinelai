import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
import ml
import synth
from features import FEATURE_NAMES, extract

HAVE_SKLEARN = ml._require_sklearn()


class LoadDegradationTest(unittest.TestCase):
    """These must pass even on the victim, which has no sklearn."""

    def test_load_missing_file_returns_none(self):
        self.assertIsNone(ml.load("/no/such/model.joblib"))

    def test_pipeline_tolerates_absent_model(self):
        # The scorer being unavailable must never raise; callers treat None as "no ML".
        self.assertIsNone(ml.load(os.path.join(tempfile.gettempdir(), "definitely-absent.joblib")))


@unittest.skipUnless(HAVE_SKLEARN, "sklearn not installed (expected on the victim)")
class TrainScoreTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        groups, labels = synth.labelled_dataset(seed=11, attack_each=40, benign_each=80)
        cls.benign = [extract(g) for g, l in zip(groups, labels) if l == 0]
        cls.attack_groups = [g for g, l in zip(groups, labels) if l == 1]
        cls.model = ml.train(cls.benign, threshold_percentile=95)

    def test_attacks_score_higher_than_benign_on_average(self):
        benign_raw = self.model.score_vectors(self.benign)
        attack_raw = self.model.score_vectors([extract(g) for g in self.attack_groups])
        self.assertGreater(sum(attack_raw) / len(attack_raw), sum(benign_raw) / len(benign_raw))

    def test_catches_most_attacks(self):
        flagged = sum(self.model.score(g)[1] for g in self.attack_groups)
        self.assertGreater(flagged / len(self.attack_groups), 0.7)

    def test_benign_false_positive_rate_is_bounded(self):
        fp = sum(s >= self.model.threshold for s in self.model.score_vectors(self.benign))
        self.assertLess(fp / len(self.benign), 0.15)

    def test_save_and_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "m.joblib")
            ml.save(self.model, path)
            loaded = ml.load(path)
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.feature_names, FEATURE_NAMES)
            g = self.attack_groups[0]
            self.assertAlmostEqual(self.model.score(g)[0], loaded.score(g)[0], places=6)

    def test_load_rejects_mismatched_feature_names(self):
        import joblib
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "m.joblib")
            ml.save(self.model, path)
            d2 = joblib.load(path)
            d2["feature_names"] = list(FEATURE_NAMES)[:-1]   # schema drift
            joblib.dump(d2, path)
            self.assertIsNone(ml.load(path))

    def test_explain_names_features_far_from_normal(self):
        brute = max(self.attack_groups, key=lambda g: sum(e.event_type == "ssh_auth_fail" for e in g))
        factors = self.model.explain(brute)
        self.assertTrue(factors)
        self.assertTrue(all(abs(f["z"]) >= 1 for f in factors))
        self.assertEqual(factors, sorted(factors, key=lambda f: -abs(f["z"])))
        self.assertIn("ssh_fail", [f["feature"] for f in factors])

    def test_classifier_and_threshold_roundtrip(self):
        groups, labels = synth.labelled_dataset(seed=11, attack_each=20, benign_each=40)
        self.model.classifier = ml.train_classifier([extract(g) for g in groups], labels)
        self.model.block_prob = 0.7
        try:
            p_attack = self.model.attack_probability(self.attack_groups[0])
            self.assertGreater(p_attack, 0.5)
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "m.joblib")
                ml.save(self.model, path)
                loaded = ml.load(path)
                self.assertEqual(loaded.block_prob, 0.7)
                self.assertAlmostEqual(loaded.attack_probability(self.attack_groups[0]), p_attack)
        finally:
            self.model.classifier, self.model.block_prob = None, None

    def test_calibration_stays_above_worst_benign(self):
        self.assertEqual(ml.calibrate_block_prob([0.1, 0.62, 0.3]), 0.67)
        self.assertEqual(ml.calibrate_block_prob([0.1]), 0.5)      # floor
        self.assertEqual(ml.calibrate_block_prob([0.99]), 0.95)    # ceiling
        self.assertIsNone(self.model.attack_probability(self.attack_groups[0]))  # no classifier

    def test_score_returns_float_and_bool(self):
        risk, flag = self.model.score(self.attack_groups[0])
        self.assertIsInstance(risk, float)
        self.assertIsInstance(flag, bool)


if __name__ == "__main__":
    unittest.main()
