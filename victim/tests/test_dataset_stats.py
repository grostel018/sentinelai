import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from dataset_stats import compute, load_labelled, main, render
from label_sessions import write_labelled
from sessions import Command, Session

DAY = 86400.0


def sess(sid, label, start, starts):
    cmds = tuple(Command(index=i, text="ls", t_start=t, t_enter=t, output_end=t + 0.01, keystrokes=0, backspaces=0)
                 for i, t in enumerate(starts))
    return Session(session_id=sid, user="u", src_ip="192.168.56.20", src_port=1, started_epoch=start,
                   mode="exec", commands=cmds, label=label)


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
        self.assertEqual(st["counts"], {"owner": 0, "script": 2, "human": 1, "ai_agent": 1})
        self.assertEqual(st["total"], 4)
        self.assertEqual(st["days"]["script"], 2)
        self.assertAlmostEqual(st["cmds"]["script"]["mean"], 2.5)
        self.assertAlmostEqual(st["cmds"]["script"]["median"], 2.5)
        self.assertEqual(st["gaps"]["script"], [0.5, 0.5, 0.5])
        self.assertEqual(st["gaps"]["human"], [])
        self.assertIsNone(st["cmds"]["owner"]["mean"])

    def test_render_mentions_targets_and_shortfall(self):
        md = render(compute(self.sessions), figure=None)
        self.assertIn("| script | 2 | 40+ |", md)
        self.assertIn("below target", md)
        self.assertIn("4 labelled sessions", md)

    def test_people_classes_without_typed_sessions_are_flagged(self):
        # scripted owner jobs (exec) must not make the owner target look met: it is about typed admin work
        owner_exec = [sess(f"o{i}", "owner", 1_800_000_000.0 + i, [0.0]) for i in range(35)]
        md = render(compute(owner_exec), figure=None)
        self.assertIn("owner has no typed (pty) sessions yet", md)
        self.assertIn("human has no typed (pty) sessions yet", md)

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
