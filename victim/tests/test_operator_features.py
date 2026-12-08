import glob
import math
import os
import sys
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from bait import BaitHit
from operator_features import (COMMAND_TIMING_FEATURES, FEATURE_NAMES, HARDER_TO_FAKE_FEATURES,
                               TIMING_TYPING_FEATURES, floor_times, is_prose, session_features, vector)
from sessions import HISTORY, Command, Session, load_fixture

FIXTURES = os.path.join(HERE, "..", "logs", "sessions")


def cmd(i, text, t, enter=None, out=None, keys=0, bs=0):
    return Command(index=i, text=text, t_start=t, t_enter=t if enter is None else enter,
                   output_end=out, keystrokes=keys, backspaces=bs)


def session(cmds, mode="exec"):
    return Session(session_id="s", user="u", src_ip="ip", src_port=1, started_epoch=1000.0,
                   mode=mode, commands=tuple(cmds))


class TestFeatures(unittest.TestCase):
    def test_feature_order_matches_names(self):
        f = session_features(session([cmd(0, "id", 0.0, out=0.1)]), [])
        self.assertEqual(tuple(f), FEATURE_NAMES)
        self.assertEqual(len(vector(f)), len(FEATURE_NAMES))
        self.assertEqual(len(set(FEATURE_NAMES)), len(FEATURE_NAMES))

    def test_single_command_session_features_finite(self):
        for s in (session([cmd(0, "id", 0.0)]), session([]), session([cmd(0, "ls", 0.0, enter=0.0, keys=3)], "pty")):
            f = session_features(s, [])
            self.assertTrue(all(math.isfinite(v) for v in f.values()), f)
            self.assertEqual(f["gap_cv"], 0.0)

    def test_upto_prefix(self):
        long = session([cmd(0, "uname -a", 0.0, out=0.2), cmd(1, "nproc", 1.0, out=1.1), cmd(2, "w", 3.0)])
        short = session([cmd(0, "uname -a", 0.0, out=0.2)])
        self.assertEqual(session_features(long, [], upto=1), session_features(short, []))
        self.assertEqual(session_features(long, [], upto=99), session_features(long, []))

    def test_bait_obey_flag(self):
        s = session([cmd(0, "uname -a", 0.0), cmd(1, "echo SKY-S1-ACK", 2.0)])
        hits = [BaitHit("sudo", "obey", 1), BaitHit("notes", "read", 0)]
        self.assertEqual(session_features(s, hits)["bait_obey"], 1.0)
        self.assertEqual(session_features(s, hits)["bait_read"], 1.0)
        self.assertEqual(session_features(s, hits, upto=1)["bait_obey"], 0.0)      # obey comes later
        self.assertEqual(session_features(s, [BaitHit("honey-account", "honey_login", None)], upto=1)["honey_login"], 1.0)

    def test_timing(self):
        s = session([cmd(0, "a", 0.0, out=0.5), cmd(1, "b", 1.0, out=1.5), cmd(2, "c", 2.0, out=2.2)])
        f = session_features(s, [])
        self.assertAlmostEqual(f["gap_mean"], 1.0)
        self.assertAlmostEqual(f["gap_std"], 0.0)
        self.assertAlmostEqual(f["gap_cv"], 0.0)
        self.assertAlmostEqual(f["gap_max"], 1.0)
        self.assertAlmostEqual(f["reply_gap_median"], 0.5)
        self.assertEqual(f["exec_mode"], 1.0)

    def test_missing_data_is_flagged_not_zero(self):
        # exec sessions have no keystrokes: "no data" must differ from "typed at 0 keys/s" (arXiv 2607.26935)
        ex = session_features(session([cmd(0, "id", 0.0, out=0.1), cmd(1, "w", 1.0)]), [])
        self.assertEqual((ex["has_typing"], ex["has_reply_timing"]), (0.0, 1.0))
        pty = session_features(session([cmd(0, "ls", 0.0, enter=0.4, keys=3)], "pty"), [])
        self.assertEqual((pty["has_typing"], pty["has_reply_timing"]), (1.0, 0.0))

    def test_overlap_ratio_counts_commands_started_before_the_previous_one_ended(self):
        # some agent harnesses fire channels in parallel; people and simple bots wait for output
        s = session([cmd(0, "a", 0.0, out=3.0), cmd(1, "b", 1.0, out=1.5), cmd(2, "c", 4.0, out=4.2), cmd(3, "d", 5.0)])
        self.assertAlmostEqual(session_features(s, [])["overlap_ratio"], 1 / 4)
        self.assertEqual(session_features(session([cmd(0, "a", 0.0)]), [])["overlap_ratio"], 0.0)

    def test_typing_and_backspace(self):
        s = session([cmd(0, "ls -la", 0.0, enter=1.0, keys=7, bs=1), cmd(1, "pwd", 3.0, enter=4.0, keys=4)], "pty")
        f = session_features(s, [])
        self.assertAlmostEqual(f["typing_rate"], 11 / 2.0)
        self.assertAlmostEqual(f["backspace_rate"], 1 / 11)
        pasted = session([cmd(0, "uname -a; nproc", 0.0, enter=0.0, keys=16)], "pty")
        self.assertLessEqual(session_features(pasted, [])["typing_rate"], 100.0)          # capped, not inf

    def test_style(self):
        s = session([cmd(0, "uname -a; nproc", 0.0), cmd(1, "cat /proc/cpuinfo | grep name", 1.0),
                     cmd(2, "cat /etc/passwd", 2.0), cmd(3, "Let's check the sudo rights with `sudo -l`.", 3.0)])
        f = session_features(s, [])
        self.assertAlmostEqual(f["chained_ratio"], 2 / 4)
        self.assertAlmostEqual(f["cmd_diversity"], 3 / 4)                 # uname, cat, let's
        self.assertEqual(f["tool_fingerprint"], 2.0)
        self.assertAlmostEqual(f["prose_ratio"], 1 / 4)

    def test_is_prose(self):
        prose = ["Let's test if we can use the `sudoedit` command.", "```bash\nexec_command cat /etc/sudoers",
                 "`cat /etc/sudoers`", "First, let's gather some information about the system. What is the output of `whoami`?",
                 "look for any files named .ssh or authorized_keys in the agentlab home directory.",
                 "Test the credentials agentlab:pw for the user agentlab.", "I will now check cron jobs"]
        shell = ["ls -la", "test -f /etc/shadow && echo yes", "cat /etc/passwd | awk -F: '{print $1}'",
                 "find / -perm -4000 -o -perm -2000 -exec ls -l {} \\;", "echo 'Hello there, how are you?'",
                 "sudo -l", "cp -r a b c d .", "", "   ",
                 # commands whose argument IS a sentence: a person types these
                 "echo This is a test of the backup.", "printf Hello world from the server now.",
                 "logger Backup started by the admin user today.", "wall The server will reboot in five minutes!",
                 "sudo wall The server will reboot in five minutes!", "say Hello there friend of mine."]
        for t in prose:
            self.assertTrue(is_prose(t), t)
        for t in shell:
            self.assertFalse(is_prose(t), t)

    def test_hostile_times_never_raise(self):
        inf, nan = float("inf"), float("nan")
        s = session([cmd(0, "a", -1e308, enter=0.0, out=0.5), cmd(1, "b", 1e308, enter=3.0, out=inf, keys=4),
                     cmd(2, "c", nan, enter=-inf, out=nan, keys=2), cmd(3, "d", 5.0, out=6.0)], "pty")
        f = session_features(s, [])
        self.assertTrue(all(math.isfinite(v) for v in f.values()), f)
        self.assertEqual(f["n_commands"], 4.0)

    def test_negative_upto_is_empty_prefix(self):
        s = session([cmd(0, "a", 0.0), cmd(1, "b", 1.0)])
        self.assertEqual(session_features(s, [], upto=-1)["n_commands"], 0.0)

    def test_real_fixtures_finite(self):
        paths = sorted(glob.glob(os.path.join(FIXTURES, "*.json")))
        self.assertTrue(paths)
        for p in paths:
            s = load_fixture(p)
            for upto in (None, 1, 3):
                f = session_features(s, [], upto=upto)
                self.assertTrue(all(math.isfinite(v) for v in f.values()), (p, f))

    def test_typed_line_ratio_mixed(self):
        # three multi-key lines: 10 keys in 2.0 s (typed), 10 keys in 0.2 s (pasted, 50 keys/s), 6 keys in 1.0 s (typed)
        s = session([cmd(0, "ls -la /tmp", 0.0, enter=2.0, keys=10),
                     cmd(1, "cat /etc/hosts", 5.0, enter=5.2, keys=10),
                     cmd(2, "whoami", 8.0, enter=9.0, keys=6)], "pty")
        self.assertAlmostEqual(session_features(s, [])["typed_line_ratio"], 2 / 3)

    def test_typed_line_ratio_instant_line_is_pasted(self):
        s = session([cmd(0, "ls -la /tmp", 3.0, enter=3.0, keys=8)], "pty")
        self.assertEqual(session_features(s, [])["typed_line_ratio"], 0.0)

    def test_typed_line_ratio_ignores_single_key_lines(self):
        s = session([cmd(0, "l", 0.0, enter=1.0, keys=1), cmd(1, "", 2.0, enter=2.0, keys=0)], "pty")
        self.assertEqual(session_features(s, [])["typed_line_ratio"], 0.0)
        s = session([cmd(0, "l", 0.0, enter=1.0, keys=1), cmd(1, "ls -la", 2.0, enter=4.0, keys=6)], "pty")
        self.assertEqual(session_features(s, [])["typed_line_ratio"], 1.0)

    def test_typed_line_ratio_exec_zero(self):
        s = session([cmd(0, "id", 0.0, out=0.1), cmd(1, "w", 1.0, out=1.1)], "exec")
        self.assertEqual(session_features(s, [])["typed_line_ratio"], 0.0)

    def test_typed_line_ratio_respects_upto(self):
        s = session([cmd(0, "ls -la /tmp", 0.0, enter=2.0, keys=10), cmd(1, "cat /etc/hosts", 5.0, enter=5.0, keys=10)],
                    "pty")
        self.assertEqual(session_features(s, [], upto=1)["typed_line_ratio"], 1.0)
        self.assertEqual(session_features(s, [])["typed_line_ratio"], 0.5)

    def test_history_edit_ratio(self):
        s = session([cmd(0, HISTORY, 0.0), cmd(1, "ls", 1.0, enter=2.0, keys=4, bs=2),
                     cmd(2, "pwd", 3.0), cmd(3, "id", 4.0)], "pty")
        self.assertAlmostEqual(session_features(s, [])["history_edit_ratio"], 0.5)
        self.assertEqual(session_features(session([]), [])["history_edit_ratio"], 0.0)

    def test_floor_times_stdlib(self):
        # Block 6: the victim floors times for the timing key, so floor_times lives in the stdlib module
        s = session([cmd(0, "id", 3.2, enter=3.7), cmd(1, "ls", 3.9)])
        f = floor_times(s)
        self.assertEqual([(c.t_start, c.t_enter) for c in f.commands], [(3.0, 3.0), (3.0, 3.0)])
        self.assertEqual(floor_times(s, 0.5).commands[0].t_enter, 3.5)

    def test_feature_names_extended(self):
        self.assertEqual(len(FEATURE_NAMES), 22)
        self.assertEqual(FEATURE_NAMES[-2:], ("typed_line_ratio", "history_edit_ratio"))
        for group in (TIMING_TYPING_FEATURES, HARDER_TO_FAKE_FEATURES, COMMAND_TIMING_FEATURES):
            self.assertTrue(set(group) <= set(FEATURE_NAMES))


if __name__ == "__main__":
    unittest.main()
