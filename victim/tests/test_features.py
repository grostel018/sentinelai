import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
import synth
from features import FEATURE_NAMES, extract, group_by_ip
from parser import parse_line
from events import Event, SSH, SSH_AUTH_FAIL

LOGS = os.path.join(HERE, "..", "logs")
TZ = timezone(timedelta(hours=3))
T0 = datetime(2026, 10, 10, 12, tzinfo=TZ)


def fv(events):
    return dict(zip(FEATURE_NAMES, extract(events)))


def fail(offset, ip="10.0.0.5", user="u"):
    return Event(ts=T0 + timedelta(seconds=offset), source=SSH, event_type=SSH_AUTH_FAIL,
                 src_ip=ip, user=user, raw="x")


class ExtractTest(unittest.TestCase):
    def test_vector_length_matches_names(self):
        self.assertEqual(len(extract([fail(0)])), len(FEATURE_NAMES))

    def test_counts_and_ratios(self):
        f = fv([fail(0, user="a"), fail(1, user="b"), fail(2, user="a")])
        self.assertEqual((f["events"], f["ssh_fail"], f["unique_users"]), (3, 3, 2))
        self.assertEqual(f["failure_ratio"], 1.0)

    def test_single_event_has_zero_duration_and_gaps(self):
        f = fv([fail(0)])
        self.assertEqual((f["duration"], f["mean_gap"], f["min_gap"], f["std_gap"]), (0, 0, 0, 0))

    def test_regular_automation_has_tiny_gap_variation(self):
        f = fv([fail(i * 0.5) for i in range(20)])
        self.assertAlmostEqual(f["min_gap"], 0.5, places=6)
        self.assertLess(f["std_gap"], 1e-6)

    def test_all_features_finite_and_float(self):
        for v in extract([fail(i) for i in range(5)]):
            self.assertIsInstance(v, float)
            self.assertEqual(v, v)   # not NaN


class RealLogFeatureTest(unittest.TestCase):
    def events(self, name):
        with open(os.path.join(LOGS, name), encoding="utf-8") as f:
            return [e for e in map(parse_line, f.read().splitlines()) if e]

    def test_hydra_run_looks_like_attack(self):
        groups = group_by_ip(self.events("ssh-bruteforce-01.log"))
        ip, evs = next((ip, e) for ip, e in groups if any(x.event_type == SSH_AUTH_FAIL for x in e))
        f = fv(evs)
        self.assertEqual(ip, "192.168.56.20")
        self.assertGreaterEqual(f["ssh_fail"], 3)
        self.assertGreater(f["failure_ratio"], 0.5)

    def test_clean_baseline_has_no_failures(self):
        for _, evs in group_by_ip(self.events("benign-03.log")):
            self.assertEqual(fv(evs)["ssh_fail"], 0)


class GroupTest(unittest.TestCase):
    def test_splits_by_ip(self):
        evs = [fail(0, "1.1.1.1"), fail(1, "2.2.2.2"), fail(2, "1.1.1.1")]
        groups = dict((ip, len(e)) for ip, e in group_by_ip(evs))
        self.assertEqual(groups, {"1.1.1.1": 2, "2.2.2.2": 1})

    def test_new_window_after_gap(self):
        evs = [fail(0), fail(10), fail(200)]   # 200 s later starts a new window
        self.assertEqual(len(group_by_ip(evs, window_seconds=60)), 2)

    def test_events_without_ip_dropped(self):
        e = Event(ts=T0, source=SSH, event_type=SSH_AUTH_FAIL, src_ip=None)
        self.assertEqual(group_by_ip([e]), [])


class SynthTest(unittest.TestCase):
    def test_reproducible(self):
        a, la = synth.labelled_dataset(seed=7)
        b, lb = synth.labelled_dataset(seed=7)
        self.assertEqual(la, lb)
        self.assertEqual([len(g) for g in a], [len(g) for g in b])

    def test_balanced_labels_present(self):
        _, labels = synth.labelled_dataset(seed=1)
        self.assertTrue(0 in labels and 1 in labels)

    def test_stealth_bruteforce_stays_under_rule_thresholds(self):
        # The whole point: a stealth run must NOT trip the rules, so ML has something to add.
        from detector import Detector
        rng = __import__("random").Random(5)
        for _ in range(20):
            g = synth.ssh_stealth_bruteforce(rng, "10.1.0.1")
            d = Detector()
            self.assertEqual([inc for e in sorted(g, key=lambda e: e.ts) for inc in d.feed(e)], [])

    def test_stealth_dataset_has_both_classes(self):
        _, labels = synth.stealth_dataset(seed=4)
        self.assertTrue(0 in labels and 1 in labels)

    def test_attacks_and_benign_separate_on_failure_ratio(self):
        import random
        rng = random.Random(3)
        atk = fv(synth.ssh_bruteforce(rng, "10.1.0.1"))
        ben = fv(synth.benign_login(rng, "10.0.0.1") or synth.benign_web(rng, "10.0.0.1"))
        self.assertGreater(atk["ssh_fail"], 5)
        self.assertLessEqual(ben["ssh_fail"], 1)


if __name__ == "__main__":
    unittest.main()


class EvaluationDatasetTest(unittest.TestCase):
    def test_returns_groups_labels_types_aligned(self):
        groups, labels, types = synth.evaluation_dataset(seed=10)
        self.assertEqual(len(groups), len(labels))
        self.assertEqual(len(labels), len(types))
        self.assertTrue(0 in labels and 1 in labels)

    def test_covers_all_attack_and_benign_types(self):
        _, labels, types = synth.evaluation_dataset(seed=10)
        present = set(types)
        for name in synth.EVAL_ATTACKS:
            self.assertIn(name, present, name)
        self.assertIn("benign", present)
        # benign groups are typed 'benign', attack groups keep their generator name
        for lab, t in zip(labels, types):
            self.assertEqual(t == "benign", lab == 0)

    def test_reproducible(self):
        a = synth.evaluation_dataset(seed=10)
        b = synth.evaluation_dataset(seed=10)
        self.assertEqual(a[1], b[1])
        self.assertEqual(a[2], b[2])

    def test_very_slow_bruteforce_evades_rules(self):
        from detector import Detector
        import random as _r
        rng = _r.Random(1)
        for _ in range(10):
            g = synth.ssh_very_slow_bruteforce(rng, "10.1.0.1")
            d = Detector()
            self.assertEqual([i for e in sorted(g, key=lambda e: e.ts) for i in d.feed(e)], [])
