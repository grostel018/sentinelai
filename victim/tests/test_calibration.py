"""calibration.py: Brier score, equal-mass ECE (top-label and classwise), reliability bins. Standard library only,
so these run on the victim too."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import calibration as cal


class TestBrier(unittest.TestCase):
    def test_perfect_and_worst(self):
        self.assertEqual(cal.brier([0, 1], [[1, 0, 0], [0, 1, 0]]), 0.0)
        self.assertEqual(cal.brier([0], [[0, 1, 0]]), 2.0)      # all mass on a wrong class: (1)^2 + (1)^2

    def test_uniform_three_classes(self):
        self.assertAlmostEqual(cal.brier([2], [[1 / 3, 1 / 3, 1 / 3]]), 2 / 3)

    def test_binary(self):
        self.assertAlmostEqual(cal.brier_binary([1, 0], [0.8, 0.3]), (0.04 + 0.09) / 2)

    def test_empty_is_none(self):
        self.assertIsNone(cal.brier([], []))
        self.assertIsNone(cal.brier_binary([], []))


class TestBins(unittest.TestCase):
    def test_equal_mass_split(self):
        self.assertEqual([len(b) for b in cal.equal_mass_bins(list(range(10)), 3)], [4, 3, 3])
        self.assertEqual([len(b) for b in cal.equal_mass_bins(list(range(2)), 10)], [1, 1])  # never empty bins

    def test_order_is_stable_on_ties(self):
        a = cal.reliability([0.5, 0.5, 0.5, 0.9], [1, 0, 1, 1], n_bins=2)
        b = cal.reliability([0.5, 0.5, 0.5, 0.9], [1, 0, 1, 1], n_bins=2)
        self.assertEqual(a, b)

    def test_reliability_bins(self):
        rel = cal.reliability([0.1, 0.2, 0.8, 0.9], [0, 0, 1, 1], n_bins=2)
        self.assertEqual([r["n"] for r in rel], [2, 2])
        self.assertAlmostEqual(rel[0]["confidence"], 0.15)
        self.assertEqual(rel[0]["frequency"], 0.0)
        self.assertAlmostEqual(rel[1]["confidence"], 0.85)
        self.assertEqual(rel[1]["frequency"], 1.0)


class TestECE(unittest.TestCase):
    def test_perfectly_calibrated_bins(self):
        # half right at 0.5, all right at 1.0
        self.assertAlmostEqual(cal.ece([0.5, 0.5, 1.0, 1.0], [1, 0, 1, 1], n_bins=2), 0.0)

    def test_overconfident(self):
        # says 0.99 and is right half the time
        self.assertAlmostEqual(cal.ece([0.99] * 4, [1, 0, 1, 0], n_bins=1), 0.49)

    def test_top_label(self):
        P = [[0.9, 0.1, 0.0], [0.2, 0.7, 0.1]]
        conf, correct = cal.top_label([0, 2], P)
        self.assertEqual(conf, [0.9, 0.7])
        self.assertEqual(correct, [1, 0])

    def test_classwise_averages_classes(self):
        P = [[1.0, 0.0], [0.0, 1.0]]
        self.assertEqual(cal.classwise_ece([0, 1], P, n_bins=1), 0.0)
        # each class is predicted 0.5 everywhere and occurs once in two -> calibrated
        self.assertAlmostEqual(cal.classwise_ece([0, 1], [[0.5, 0.5], [0.5, 0.5]], n_bins=1), 0.0)

    def test_classwise_only_listed_classes(self):
        # class 2 never occurs and is never predicted: it must not dilute the average
        P = [[0.9, 0.1, 0.0], [0.9, 0.1, 0.0]]
        self.assertAlmostEqual(cal.classwise_ece([0, 0], P, n_bins=1, classes=[0, 1]), (0.1 + 0.1) / 2)

    def test_empty(self):
        self.assertIsNone(cal.ece([], [], n_bins=10))

    def test_bad_lengths(self):
        with self.assertRaises(ValueError):
            cal.ece([0.5], [1, 0])


class TestSummary(unittest.TestCase):
    def test_summary_fields(self):
        classes = ["script", "human", "ai_agent"]
        y = ["script", "human", "ai_agent", "script"]
        P = [[0.9, 0.05, 0.05], [0.1, 0.8, 0.1], [0.2, 0.1, 0.7], [0.4, 0.1, 0.5]]
        s = cal.summary(y, P, classes, auto=("script", "ai_agent"), n_bins=2)
        self.assertEqual(set(s), {"n", "n_bins", "brier", "ece_top", "ece_classwise", "brier_auto", "ece_auto",
                                  "mean_confidence", "accuracy", "reliability_top", "reliability_auto", "n_wrong",
                                  "n_wrong_confident"})
        self.assertEqual((s["n_wrong"], s["n_wrong_confident"]), (1, 0))   # the 0.5 ai_agent guess on a script
        self.assertEqual(s["n"], 4)
        self.assertAlmostEqual(s["accuracy"], 0.75)
        self.assertAlmostEqual(s["mean_confidence"], (0.9 + 0.8 + 0.7 + 0.5) / 4)
        # P(auto) = P(script) + P(ai_agent): 0.95, 0.2, 0.9, 0.9 vs truth 1, 0, 1, 1
        self.assertAlmostEqual(s["brier_auto"], (0.0025 + 0.04 + 0.01 + 0.01) / 4)

    def test_confident_errors_counted(self):
        s = cal.summary(["a", "b"], [[0.995, 0.005], [0.999, 0.001]], ["a", "b"], auto=())
        self.assertEqual((s["n_wrong"], s["n_wrong_confident"]), (1, 1))
        self.assertIsNone(s["brier_auto"])
        self.assertEqual(s["reliability_auto"], [])

    def test_rejects_unknown_label(self):
        with self.assertRaises(ValueError):
            cal.summary(["cat"], [[1.0, 0.0]], ["a", "b"])


if __name__ == "__main__":
    unittest.main()
