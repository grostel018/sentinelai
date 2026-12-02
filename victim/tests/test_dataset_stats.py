import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from dataset_stats import (MIN_HUMAN_DAYS, MIN_OWNER_HUMAN, TARGETS, compute, label_sources, load_labelled, main,
                           render)
from label_sessions import write_labelled
from sessions import CLASSES, Command, Session

DAY = 86400.0


def sess(sid, label, start, starts, user="u", mode="exec"):
    cmds = tuple(Command(index=i, text="ls", t_start=t, t_enter=t, output_end=t + 0.01, keystrokes=0, backspaces=0)
                 for i, t in enumerate(starts))
    return Session(session_id=sid, user=user, src_ip="192.168.56.20", src_port=1, started_epoch=start,
                   mode=mode, commands=cmds, label=label)


class TestStats(unittest.TestCase):
    def setUp(self):
        self.sessions = [
            sess("a", "script", 1_800_000_000.0, [0.0, 0.5, 1.0]),
            sess("b", "script", 1_800_000_000.0 + DAY, [0.0, 0.5]),
            sess("c", "human", 1_800_000_000.0, [0.0]),          # single command: no gaps, no crash
            sess("d", "ai_agent", 1_800_000_000.0, []),          # login then exit
        ]

    def test_counts_and_commands(self):
        st = compute(self.sessions)
        self.assertEqual(st["counts"], {"script": 2, "human": 1, "ai_agent": 1})
        self.assertEqual(st["total"], 4)
        self.assertEqual(st["days"]["script"], 2)
        self.assertAlmostEqual(st["cmds"]["script"]["mean"], 2.5)
        self.assertAlmostEqual(st["cmds"]["script"]["median"], 2.5)
        self.assertEqual(st["gaps"]["script"], [0.5, 0.5, 0.5])
        self.assertEqual(st["gaps"]["human"], [])
        self.assertIsNone(compute(self.sessions[:2])["cmds"]["human"]["mean"])

    def test_render_mentions_targets_and_shortfall(self):
        md = render(compute(self.sessions), figure=None)
        self.assertIn("| script | 2 | 40+ |", md)
        self.assertIn("below target", md)
        self.assertIn("4 labelled sessions", md)

    def test_people_classes_without_typed_sessions_are_flagged(self):
        # exec sessions must not make the human target look met: it is about a person typing
        human_exec = [sess(f"o{i}", "human", 1_800_000_000.0 + i, [0.0]) for i in range(35)]
        md = render(compute(human_exec), figure=None)
        self.assertIn("human has no typed (pty) sessions yet", md)

    def test_targets_three_classes(self):
        self.assertEqual(set(TARGETS), set(CLASSES))
        self.assertEqual(TARGETS, {"script": (40, None), "human": (20, None), "ai_agent": (30, None)})
        self.assertEqual((MIN_HUMAN_DAYS, MIN_OWNER_HUMAN), (3, 5))

    def test_by_user_and_label_source(self):
        ss = [sess("o1", "human", 1_800_000_000.0, [0.0, 1.0], user="deploy", mode="pty"),
              sess("i1", "human", 1_800_000_000.0 + DAY, [0.0], user="intruder", mode="pty"),
              sess("i2", "human", 1_800_000_000.0 + DAY, [0.0], user="intruder", mode="pty"),
              sess("b1", "script", 1_800_000_000.0, [0.0], user="testuser")]
        tmp = tempfile.mkdtemp()
        try:
            src = ["account", "account", "ledger", "ledger:owner_jobs"]
            write_labelled([{"session": s, "label": s.label, "label_source": k, "source": "lab", "run_id": ""}
                            for s, k in zip(ss, src)], tmp)
            st = compute(load_labelled(tmp), label_sources(tmp))
        finally:
            shutil.rmtree(tmp)
        self.assertEqual(st["by_user"], {"deploy": {"script": 0, "human": 1, "ai_agent": 0},
                                         "intruder": {"script": 0, "human": 2, "ai_agent": 0},
                                         "testuser": {"script": 1, "human": 0, "ai_agent": 0}})
        self.assertEqual(st["label_sources"], {"account": 2, "ledger": 1, "ledger:owner_jobs": 1})
        md = render(st, figure=None)
        self.assertIn("| intruder | 0 | 2 | 0 |", md)
        self.assertIn("Label source: account 2, ledger 1, ledger:owner_jobs 1", md)
        self.assertIn("human: 3 typed sessions (deploy 1, intruder 2) on 2 day(s); target 20+ on ≥ 3 days, "
                      "≥ 5 from deploy", md)

    def test_missing_labels_csv_is_a_clean_error(self):
        tmp = tempfile.mkdtemp()
        try:
            with self.assertRaises(SystemExit) as cm:
                main(["--sessions", tmp, "--out", os.path.join(tmp, "d.md")])
            self.assertEqual(cm.exception.code, 2)
        finally:
            shutil.rmtree(tmp)

    def test_load_labelled_reads_csv_dir(self):
        tmp = tempfile.mkdtemp()
        try:
            write_labelled([{"session": s, "label": s.label, "label_source": "ledger", "source": "lab", "run_id": ""}
                            for s in self.sessions], tmp)
            self.assertEqual(sorted(s.session_id for s in load_labelled(tmp)), ["a", "b", "c", "d"])
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
