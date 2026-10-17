import os
import sys
import unittest
from collections import Counter
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from detector import Detector, BRUTEFORCE, USER_ENUM, WEB_RECON, CORRELATED
from events import Event, SSH, NGINX, SSH_AUTH_FAIL, SSH_INVALID_USER, HTTP_REQUEST
from parser import parse_line

LOGS = os.path.join(HERE, "..", "logs")
TZ = timezone(timedelta(hours=3))
T0 = datetime(2026, 10, 10, 12, 0, 0, tzinfo=TZ)


def events_from(*names):
    out = []
    for name in names:
        with open(os.path.join(LOGS, name), encoding="utf-8") as f:
            out += [e for e in map(parse_line, f.read().splitlines()) if e]
    return sorted(out, key=lambda e: e.ts)   # merge several files in time order


def run(events, config=None):
    d = Detector(config)
    return [inc for e in events for inc in d.feed(e)]


def fail(offset, ip="10.0.0.5", user="u"):
    return Event(ts=T0 + timedelta(seconds=offset), source=SSH, event_type=SSH_AUTH_FAIL,
                 src_ip=ip, user=user, raw=f"fail@{offset}")


def invalid(offset, ip="10.0.0.5"):
    return Event(ts=T0 + timedelta(seconds=offset), source=SSH, event_type=SSH_INVALID_USER,
                 src_ip=ip, user="x", raw=f"invalid@{offset}")


def http(offset, status, ip="10.0.0.5"):
    return Event(ts=T0 + timedelta(seconds=offset), source=NGINX, event_type=HTTP_REQUEST,
                 src_ip=ip, method="GET", path="/p", status=status, raw=f"http{status}@{offset}")


class RealLogsTest(unittest.TestCase):
    def test_hydra_run_is_one_bruteforce_incident(self):
        incs = run(events_from("ssh-bruteforce-01.log"))
        self.assertEqual([(i.kind, i.src_ip) for i in incs], [(BRUTEFORCE, "192.168.56.20")])
        self.assertEqual(incs[0].attack_ids, ("T1110.001",))
        self.assertEqual(incs[0].severity, "high")

    def test_gobuster_run_is_one_recon_incident(self):
        incs = run(events_from("recon-01.log"))
        self.assertEqual([(i.kind, i.src_ip) for i in incs], [(WEB_RECON, "192.168.56.20")])
        self.assertEqual(incs[0].attack_ids, ("T1595.003",))

    def test_recon_plus_bruteforce_from_same_ip_is_correlated(self):
        incs = run(events_from("ssh-bruteforce-01.log", "recon-01.log"))
        self.assertEqual(Counter(i.kind for i in incs), Counter({BRUTEFORCE: 1, WEB_RECON: 1, CORRELATED: 1}))
        corr = next(i for i in incs if i.kind == CORRELATED)
        self.assertEqual(corr.severity, "critical")
        self.assertEqual(set(corr.attack_ids), {"T1595.003", "T1110.001"})

    def test_clean_baseline_has_no_incidents(self):
        self.assertEqual(run(events_from("benign-03.log")), [])

    def test_human_typos_and_one_invalid_user_are_not_attacks(self):
        # benign-02: four mistyped passwords over ~30 s plus a single invalid-user attempt
        self.assertEqual(run(events_from("benign-02.log")), [])

    def test_single_invalid_user_attempts_are_not_enumeration(self):
        self.assertEqual(run(events_from("ssh-invalid-user-01.log")), [])

    def test_miscellaneous_nginx_lines_are_not_recon(self):
        self.assertEqual(run(events_from("nginx-other-01.log")), [])


class RuleBoundaryTest(unittest.TestCase):
    def test_burst_threshold_edges(self):
        self.assertEqual(run([fail(0), fail(2)]), [])                       # 2 failures: below 3
        self.assertEqual(len(run([fail(0), fail(2), fail(4)])), 1)          # 3 within 5 s
        self.assertEqual(run([fail(0), fail(3), fail(6)]), [])              # 3 failures, 6 s apart in total

    def test_sustained_threshold(self):
        slow = [fail(i * 14) for i in range(5)]                             # 5 failures in 56 s
        self.assertEqual([i.kind for i in run(slow)], [BRUTEFORCE])
        slower = [fail(i * 16) for i in range(5)]                           # 5 failures in 64 s
        self.assertEqual(run(slower), [])

    def test_different_ips_are_counted_separately(self):
        evs = [fail(0, "1.1.1.1"), fail(1, "2.2.2.2"), fail(2, "1.1.1.1"), fail(3, "2.2.2.2")]
        self.assertEqual(run(evs), [])

    def test_cooldown_suppresses_repeats_then_allows_new_incident(self):
        burst = [fail(i) for i in range(3)]
        self.assertEqual(len(run(burst + [fail(10), fail(11), fail(12)])), 1)       # inside cooldown
        later = [fail(100), fail(101), fail(102)]
        self.assertEqual(len(run(burst + later)), 2)                                 # after 60 s cooldown

    def test_user_enumeration(self):
        self.assertEqual(run([invalid(0), invalid(10)]), [])
        self.assertEqual([i.kind for i in run([invalid(0), invalid(10), invalid(20)])], [USER_ENUM])

    def test_invalid_user_attempts_do_not_count_as_bruteforce(self):
        self.assertEqual(run([invalid(0), invalid(1)]), [])

    def test_only_404s_count_as_recon(self):
        self.assertEqual(run([http(i, 200) for i in range(10)]), [])
        self.assertEqual(run([http(i, 405) for i in range(10)]), [])
        self.assertEqual([i.kind for i in run([http(i, 404) for i in range(5)])], [WEB_RECON])

    def test_correlation_requires_same_ip_and_window(self):
        different = [fail(0, "1.1.1.1"), fail(1, "1.1.1.1"), fail(2, "1.1.1.1")] + \
                    [http(10 + i, 404, "2.2.2.2") for i in range(5)]
        self.assertNotIn(CORRELATED, [i.kind for i in run(different)])
        too_late = [fail(0), fail(1), fail(2)] + [http(2000 + i, 404) for i in range(5)]
        self.assertNotIn(CORRELATED, [i.kind for i in run(too_late)])

    def test_recon_first_then_bruteforce_is_correlated(self):
        evs = [http(i, 404) for i in range(5)] + [fail(100), fail(101), fail(102)]
        self.assertEqual(Counter(i.kind for i in run(evs)),
                         Counter({WEB_RECON: 1, BRUTEFORCE: 1, CORRELATED: 1}))

    def test_late_arriving_event_does_not_crash_or_double_count(self):
        evs = [fail(0), fail(1), fail(3), fail(2)]   # last one arrives out of order
        self.assertEqual(len(run(evs)), 1)

    def test_events_without_ip_are_ignored(self):
        e = Event(ts=T0, source=SSH, event_type=SSH_AUTH_FAIL, src_ip=None)
        self.assertEqual(run([e, e, e, e]), [])

    def test_config_overrides_thresholds(self):
        self.assertEqual(len(run([fail(0), fail(1)], {"ssh_burst_failures": 2})), 1)

    def test_evidence_is_capped(self):
        incs = run([fail(i * 0.1) for i in range(30)], {"ssh_burst_failures": 25})
        self.assertLessEqual(len(incs[0].evidence), 10)


if __name__ == "__main__":
    unittest.main()
