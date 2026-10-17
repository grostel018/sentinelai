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

    def test_ignores_irrelevant_and_ipless_events(self):
        det = MLDetector(FakeModel(flag_at=1), {"min_events": 1})
        noip = Event(ts=T0, source=SSH, event_type=SSH_AUTH_FAIL, src_ip=None)
        self.assertEqual(det.feed(noip), ([], None))


if __name__ == "__main__":
    unittest.main()
