import csv
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from label_sessions import clock_offset, lost_labels, main, match, run_of, unmatched, write_labelled
from sessions import Command, Session, load_fixture


def sess(sid, user="testuser", ip="192.168.56.20", start=1000.0, label=None):
    cmd = Command(index=0, text="id", t_start=0.0, t_enter=0.0, output_end=0.01, keystrokes=0, backspaces=0)
    return Session(session_id=sid, user=user, src_ip=ip, src_port=5000, started_epoch=start,
                   mode="exec", commands=(cmd,), label=label)


def run(label, user="testuser", t_start=1000.0, t_end=1030.0, run_id="r1"):
    return {"run_id": run_id, "label": label, "tool": "t", "user": user, "src_ip": "192.168.56.20",
            "t_start": t_start, "t_end": t_end, "notes": ""}


class TestMatch(unittest.TestCase):
    def test_ledger_window_labels(self):
        ledger = [run("script", t_start=1000.0, t_end=1030.0)]
        out = match([sess("in", start=1010.0), sess("early", start=996.0), sess("late", start=1034.0),
                     sess("too-early", start=990.0), sess("other-user", user="agentlab", start=1010.0)], ledger)
        labels = {s.session_id: s.label for s in out}
        self.assertEqual(labels, {"in": "script", "early": "script", "late": "script",
                                  "too-early": None, "other-user": None})

    def test_owner_by_host_ip(self):
        out = match([sess("own", user="deploy", ip="192.168.56.1"),
                     sess("not-host", user="deploy", ip="192.168.56.20"),
                     sess("host-other-user", user="testuser", ip="192.168.56.1")], [])
        labels = {s.session_id: s.label for s in out}
        self.assertEqual(labels, {"own": "owner", "not-host": None, "host-other-user": None})

    def test_ledger_beats_owner_rule(self):
        # the human-intruder playbook may log in as deploy from the host; the ledger line wins
        out = match([sess("h", user="deploy", ip="192.168.56.1")], [run("human", user="deploy")])
        self.assertEqual(out[0].label, "human")

    def test_unmatched_stays_none(self):
        # two overlapping runs with different labels: ambiguous, so never guessed
        ledger = [run("script", run_id="a"), run("ai_agent", t_start=1020.0, t_end=1060.0, run_id="b")]
        out = match([sess("both", start=1022.0), sess("none", start=5000.0)], ledger)
        self.assertEqual([s.label for s in out], [None, None])
        self.assertEqual(sorted(s.session_id for s in unmatched(out)), ["both", "none"])

    def test_same_label_overlap_is_fine(self):
        ledger = [run("script", run_id="a"), run("script", t_start=1020.0, t_end=1060.0, run_id="b")]
        self.assertEqual(match([sess("x", start=1022.0)], ledger)[0].label, "script")

    def test_bad_ledger_rows_ignored(self):
        ledger = [{"label": "script"}, run("hacker"), run("script", t_start="x"), run("ai_agent"),
                  ["not", "a", "dict"], None, run("human", t_start="-inf", t_end="inf"), run("owner", t_end="nan")]
        self.assertEqual(match([sess("x")], ledger)[0].label, "ai_agent")

    def test_lost_labels_reported(self):
        before = [sess("a", label="human"), sess("b", label="script"), sess("c")]
        after = [sess("a"), sess("b", label="script"), sess("c")]
        self.assertEqual([s.session_id for s in lost_labels(before, after)], ["a"])

    def test_run_id_is_latest_run_started_before_session(self):
        ledger = [run("script", t_start=1000.0, t_end=1010.0, run_id="A"),
                  run("script", t_start=1011.0, t_end=1020.0, run_id="B")]
        ss = [sess("in-b", start=1013.0), sess("in-a", start=1005.0), sess("before-a", start=998.0),
              sess("owner", user="deploy", ip="192.168.56.1", start=5000.0)]
        self.assertEqual([run_of(s, ledger) for s in ss], ["B", "A", "A", ""])

    def test_clock_offset_median(self):
        ledger = [run("script", t_start=1000.0, run_id="a"), run("script", t_start=2000.0, run_id="b"),
                  run("script", t_start=3000.0, run_id="c")]
        ss = [sess("a", start=1002.0), sess("b", start=2003.0), sess("c", start=3001.0)]
        self.assertAlmostEqual(clock_offset(ss, ledger), 2.0)
        self.assertIsNone(clock_offset([], ledger))


class TestWrite(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_write_labelled_fixtures_and_csv(self):
        ss = match([sess("a/b c"), sess("own", user="deploy", ip="192.168.56.1", start=50.0),
                    sess("none", start=9000.0)], [run("script")])
        csv_path = write_labelled(ss, self.tmp, ledger=[run("script")])
        with open(csv_path, newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual({r["session_id"]: r["label"] for r in rows}, {"a/b c": "script", "own": "owner"})
        self.assertEqual({r["session_id"]: r["run_id"] for r in rows}, {"a/b c": "r1", "own": ""})
        files = sorted(n for n in os.listdir(self.tmp) if n.endswith(".json"))
        self.assertEqual(len(files), 2)                     # unlabelled sessions are not saved as fixtures
        for r in rows:
            self.assertEqual(load_fixture(os.path.join(self.tmp, r["fixture"])).label, r["label"])
        with open(csv_path, "rb") as f:
            self.assertNotIn(b"\r\n", f.read())             # same bytes on Windows and the victim

    def test_fixture_names_never_collide(self):
        ss = [sess("a/b", label="script"), sess("a_b", start=1001.0, label="owner")]
        csv_path = write_labelled(ss, self.tmp)
        with open(csv_path, newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len({r["fixture"] for r in rows}), 2)
        for r in rows:
            self.assertEqual(load_fixture(os.path.join(self.tmp, r["fixture"])).session_id, r["session_id"])

    def test_missing_ledger_is_a_clean_error(self):
        with self.assertRaises(SystemExit) as cm:
            main(["--ledger", os.path.join(self.tmp, "nope.jsonl"), "--out", self.tmp])
        self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
