import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from ml_detector import MLDetector, ML_ANOMALY
from events import Event, SSH, SSH_AUTH_FAIL

TZ = timezone(timedelta(hours=3))
T0 = datetime(2026, 10, 17, 12, tzinfo=TZ)


class FakeModel:
    """Flags an IP once its buffer has >= flag_at events; returns a fixed risk."""
    def __init__(self, flag_at=3, risk=0.9):
        self.flag_at, self.risk = flag_at, risk

    def score(self, events):
        return (self.risk, len(events) >= self.flag_at)


class TwoStageModel(FakeModel):
    """Anomalous from flag_at events; P(attack) grows with the number of events seen."""
    block_prob = 0.6

    def attack_probability(self, events):
        return min(1.0, 0.1 * len(events))

    def explain(self, events):
        return [{"feature": "ssh_fail", "label": "failed SSH logins", "value": float(len(events)),
                 "typical": 0.2, "z": 9.0}]


def fail(offset, ip="10.0.0.5"):
    return Event(ts=T0 + timedelta(seconds=offset), source=SSH, event_type=SSH_AUTH_FAIL,
                 src_ip=ip, user="u", raw=f"f{offset}")


def run(det, events):
    out = []
    for e in events:
        incs, score = det.feed(e)
        out.append((incs, score))
    return out


class MLDetectorTest(unittest.TestCase):
    def test_no_model_does_nothing(self):
        det = MLDetector(None)
        self.assertEqual(det.feed(fail(0)), ([], None))

    def test_needs_min_events_before_scoring(self):
        det = MLDetector(FakeModel(), {"min_events": 3})
        self.assertEqual(det.feed(fail(0))[0], [])
        self.assertEqual(det.feed(fail(1))[0], [])
        incs, score = det.feed(fail(2))
        self.assertEqual([i.kind for i in incs], [ML_ANOMALY])
        self.assertEqual(score, 0.9)

    def test_anomaly_incident_fields(self):
        det = MLDetector(FakeModel(flag_at=3), {"min_events": 3})
        inc = run(det, [fail(0), fail(1), fail(2)])[-1][0][0]
        self.assertEqual((inc.kind, inc.src_ip, inc.severity, inc.attack_ids), (ML_ANOMALY, "10.0.0.5", "medium", ()))
        self.assertIn("no rule threshold", inc.summary)

    def test_cooldown_prevents_repeat_alerts(self):
        det = MLDetector(FakeModel(flag_at=3), {"min_events": 3, "cooldown_seconds": 120})
        fired = [i for incs, _ in run(det, [fail(i) for i in range(8)]) for i in incs]
        self.assertEqual(len(fired), 1)   # one alert despite many anomalous events

    def test_window_drops_old_events(self):
        det = MLDetector(FakeModel(flag_at=3), {"min_events": 3, "window_seconds": 60})
        # two events, then a long gap, then one event: buffer should not reach 3 in-window
        self.assertEqual(run(det, [fail(0), fail(1), fail(500)])[-1][0], [])

    def test_benign_model_never_fires(self):
        det = MLDetector(FakeModel(flag_at=999), {"min_events": 3})
        self.assertEqual([i for incs, _ in run(det, [fail(i) for i in range(10)]) for i in incs], [])

    def test_per_ip_isolation(self):
        det = MLDetector(FakeModel(flag_at=3), {"min_events": 3})
        mixed = [fail(0, "1.1.1.1"), fail(1, "2.2.2.2"), fail(2, "1.1.1.1"), fail(3, "2.2.2.2")]
        self.assertEqual([i for incs, _ in run(det, mixed) for i in incs], [])  # 2 each, below 3

    def test_current_score(self):
        det = MLDetector(FakeModel(), {"min_events": 3})
        self.assertIsNone(det.current_score("10.0.0.5"))
        run(det, [fail(0), fail(1), fail(2)])
        self.assertEqual(det.current_score("10.0.0.5"), 0.9)

    def test_long_window_catches_very_slow_attack(self):
        # one attempt every 100 s: the 120 s window never holds 3, the 900 s SSH window does
        det = MLDetector(FakeModel(flag_at=4), {"min_events": 3, "window_seconds": 120,
                                                "long_window_seconds": 900, "long_min_events": 4})
        fired = [i for incs, _ in run(det, [fail(100 * k) for k in range(5)]) for i in incs]
        self.assertEqual(len(fired), 1)
        self.assertEqual(fired[0].count, 4)

    def test_long_window_can_be_disabled(self):
        det = MLDetector(FakeModel(flag_at=4), {"long_window_seconds": 0})
        self.assertEqual([i for incs, _ in run(det, [fail(100 * k) for k in range(6)]) for i in incs], [])

    def test_alert_carries_probability_and_reasons(self):
        det = MLDetector(TwoStageModel(flag_at=3), {"min_events": 3})
        inc = run(det, [fail(0), fail(1), fail(2)])[-1][0][0]
        self.assertAlmostEqual(inc.attack_prob, 0.3)
        self.assertEqual(inc.factors[0]["feature"], "ssh_fail")
        self.assertIn("failed SSH logins", inc.summary)

    def test_escalates_from_review_to_block_inside_cooldown(self):
        det = MLDetector(TwoStageModel(flag_at=3), {"min_events": 3, "cooldown_seconds": 600})
        fired = [i for incs, _ in run(det, [fail(i) for i in range(8)]) for i in incs]
        # first alert at 3 events (P 0.3, review); re-alert once P reaches 0.6 despite the cooldown
        self.assertEqual([round(i.attack_prob, 1) for i in fired], [0.3, 0.6])

    def test_ignores_irrelevant_and_ipless_events(self):
        det = MLDetector(FakeModel(flag_at=1), {"min_events": 1})
        noip = Event(ts=T0, source=SSH, event_type=SSH_AUTH_FAIL, src_ip=None)
        self.assertEqual(det.feed(noip), ([], None))


if __name__ == "__main__":
    unittest.main()
