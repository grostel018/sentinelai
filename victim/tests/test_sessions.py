import json
import math
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from sessions import HISTORY, Command, Session, load_dir, load_fixture, parse_exec, parse_pty, save_fixture

REC = os.path.join(HERE, "data", "rec")
HEADER_IN = b'Script started on 2026-11-26 22:00:00+03:00 [COMMAND="bash" TTY="/dev/pts/0"]\n'
HEADER_OUT = HEADER_IN
TRAILER = b'\nScript done on 2026-11-26 22:01:00+03:00 [COMMAND_EXIT_CODE="0"]\n'
META = {"session_id": "s1", "user": "deploy", "src_ip": "192.168.56.1", "src_port": 5000,
        "started_epoch": 1000.0, "mode": "pty"}


def build(events):
    """events: list of (kind, delay, bytes) with kind 'I' or 'O' -> (in_bytes, out_bytes, timing_text)."""
    inp, out, lines = [HEADER_IN], [HEADER_OUT], ["H 0.000000 START_TIME 2026-11-26 22:00:00+03:00"]
    for kind, delay, data in events:
        (inp if kind == "I" else out).append(data)
        lines.append(f"{kind} {delay:.6f} {len(data)}")
    return b"".join(inp) + TRAILER, b"".join(out) + TRAILER, "\n".join(lines) + "\n"


def typed(text, gap=0.1, first=0.5):
    """One I event per byte, like a person typing."""
    return [("I", first if i == 0 else gap, bytes([b])) for i, b in enumerate(text.encode())]


class ParsePtyTest(unittest.TestCase):
    def test_three_commands_with_timing(self):
        ev = typed("ls\r") + [("O", 0.05, b"a b\r\n$ ")] + typed("whoami\r") + [("O", 0.05, b"deploy\r\n$ ")] \
            + typed("exit\r") + [("O", 0.05, b"exit\r\n")]
        s = parse_pty(META, *build(ev))
        self.assertEqual([c.text for c in s.commands], ["ls", "whoami", "exit"])
        enters = [c.t_enter for c in s.commands]
        self.assertEqual(enters, sorted(enters))
        self.assertEqual(len(set(enters)), 3)
        self.assertIsNotNone(s.commands[0].output_end)
        self.assertIsNotNone(s.commands[1].output_end)
        self.assertGreater(s.commands[1].t_start, s.commands[0].output_end)
        self.assertEqual(s.commands[0].keystrokes, 3)
        self.assertEqual(s.mode, "pty")
        self.assertEqual(s.session_id, "s1")

    def test_times_are_relative_to_session_start(self):
        s = parse_pty(META, *build(typed("id\r", gap=0.2, first=1.0)))
        c = s.commands[0]
        self.assertAlmostEqual(c.t_start, 1.0, places=6)
        self.assertAlmostEqual(c.t_enter, 1.4, places=6)

    def test_escape_sequences_and_backspace(self):
        s = parse_pty(META, *build(typed("ls -la\x7f\x7fh\x1b[D\x1b[C\x1bOH\x1bOF\r")))   # arrows that only move
        self.assertEqual(s.commands[0].text, "ls -h")
        self.assertEqual(s.commands[0].backspaces, 2)
        self.assertEqual(s.commands[0].keystrokes, 14)        # 9 keys + 4 escape sequences (one key each) + Enter

    def test_history_recall_is_kept_as_a_command(self):
        # Up replaces the line with a history entry the recording never shows: keep the command, mark it
        ev = typed("ls\r") + [("O", 0.1, b"x\r\n")] + [("I", 0.5, b"\x1b[A"), ("I", 0.3, b"\r")]
        ev += [("O", 0.1, b"y\r\n"), ("I", 0.5, b"\x12")] + typed("pass\r", first=0.2)       # Ctrl-R search
        ev += [("I", 0.5, b"\x1bOA")] + typed(" -l\r", first=0.2)                         # recall, then edit
        s = parse_pty(META, *build(ev))
        self.assertEqual([c.text for c in s.commands], ["ls", HISTORY, HISTORY, HISTORY + " -l"])

    def test_cursor_editing(self):
        s = parse_pty(META, *build(
            typed("ls -l") + [("I", 0.2, b"\x1b[D"), ("I", 0.2, b"\x1b[D")] + typed("a\r")            # ls a-l
            + typed("cat /etc/shadow") + [("I", 0.2, b"\x17")] + typed("passwd\r")                  # Ctrl-W
            + typed("echo hi") + [("I", 0.2, b"\x01")] + typed("x\x05y\r")                          # Ctrl-A / Ctrl-E
            + typed("abc") + [("I", 0.2, b"\x1b[D"), ("I", 0.2, b"\x1b[3~")] + typed("\r")         # Delete key
            + typed("rm x") + [("I", 0.2, b"\x01"), ("I", 0.2, b"\x0b")] + typed("id\r")))         # Ctrl-K
        # bash's Ctrl-W (unix-word-rubout) deletes back to the previous space: "/etc/shadow" goes as one word
        self.assertEqual([c.text for c in s.commands], ["ls a-l", "cat passwd", "xecho hiy", "ab", "id"])

    def test_password_prompt_line_is_not_a_command(self):
        ev = typed("sudo -l\r") + [("O", 0.1, b"\r\n[sudo] password for testuser: ")] + typed("letmein\r")
        ev += [("O", 0.4, b"\r\nUser testuser may run...\r\n$ ")] + typed("id\r")
        s = parse_pty(META, *build(ev))
        self.assertEqual([c.text for c in s.commands], ["sudo -l", "id"])
        self.assertGreater(s.commands[0].output_end, s.commands[0].t_enter)

    def test_only_a_live_prompt_hides_the_next_line(self):
        # seen live: after a failed `su`, the line break arrives as its own chunk; the next command is real
        ev = typed("su testuser -c id\r") + [("O", 0.1, b"\r\nPassword: ")] + typed("wrongpass\r")
        ev += [("O", 2.0, b"\r\n"), ("O", 0.1, b"su: Authentication failure\r\n$ ")] + typed("vim x\r")
        s = parse_pty(META, *build(ev))
        self.assertEqual([c.text for c in s.commands], ["su testuser -c id", "vim x"])

    def test_fullscreen_program_keys_are_not_commands(self):
        ev = typed("vim notes.txt\r") + [("O", 0.1, b"\x1b[?104"), ("O", 0.05, b"9h\x1b[H~\r\n~")]   # split sequence
        ev += typed("ihello world\x1b:wq\r") + [("O", 0.1, b"\x1b[?1049l$ ")] + typed("id\r")
        s = parse_pty(META, *build(ev))
        self.assertEqual([c.text for c in s.commands], ["vim notes.txt", "id"])

    def test_invalid_utf8_and_split_multibyte_do_not_raise(self):
        e = "é".encode()  # two bytes, delivered in two chunks
        ev = [("I", 0.1, b"echo "), ("I", 0.1, e[:1]), ("I", 0.1, e[1:]), ("I", 0.1, b"\xff\r")]
        s = parse_pty(META, *build(ev))
        self.assertTrue(s.commands[0].text.startswith("echo é"))

    def test_ctrl_c_and_ctrl_u_discard_the_line(self):
        s = parse_pty(META, *build(typed("rm -rf /\x03") + typed("oops\x15ls\r")))
        self.assertEqual([c.text for c in s.commands], ["ls"])

    def test_tab_and_empty_lines_are_not_commands(self):
        s = parse_pty(META, *build(typed("\r") + typed("cat /et\tc/hosts\r")))
        self.assertEqual([c.text for c in s.commands], ["cat /etc/hosts"])

    def test_header_and_trailer_are_not_commands(self):
        s = parse_pty(META, *build(typed("pwd\r")))
        self.assertEqual([c.text for c in s.commands], ["pwd"])

    def test_truncated_recording_parses(self):
        inp, out, tm = build(typed("ls\r") + [("O", 0.1, b"x\r\n")] + typed("whoami\r") + typed("unfinished"))
        tm = tm[: len(tm) - 7]          # cut mid-line
        inp = inp[: len(inp) - 70]      # input file shorter than the timing says (trailer + half a line gone)
        s = parse_pty(META, inp, out, tm)
        self.assertEqual([c.text for c in s.commands], ["ls", "whoami"])
        self.assertIsNone(s.commands[-1].output_end)

    def test_garbage_does_not_raise(self):
        s = parse_pty(META, b"", b"", "I nonsense\nO 1 2 3\n\x00\n")
        self.assertEqual(s.commands, ())

    def test_non_finite_delay_is_damage(self):
        for bad in ("nan", "inf", "1e308"):
            inp, out, tm = build(typed("ls\r") + [("O", 0.1, b"x\r\n")] + typed("id\r"))
            lines = tm.splitlines()
            i = next(k for k, l in enumerate(lines) if l.startswith("O"))
            lines[i] = f"O {bad} 3"               # a corrupt delay on the output line
            s = parse_pty(META, inp, out, "\n".join(lines) + "\n")
            times = [t for c in s.commands for t in (c.t_start, c.t_enter, c.output_end) if t is not None]
            self.assertTrue(all(math.isfinite(t) and t < 1e7 for t in times), (bad, times))

    def test_real_typed_recording(self):
        with open(os.path.join(REC, "typed-4cmds.in"), "rb") as f:
            inp = f.read()
        with open(os.path.join(REC, "typed-4cmds.out"), "rb") as f:
            out = f.read()
        with open(os.path.join(REC, "typed-4cmds.tm"), encoding="utf-8") as f:
            tm = f.read()
        s = parse_pty(META, inp, out, tm)
        self.assertEqual([c.text for c in s.commands], ["ls /etc | head -3", "whoami", "echo hello", "exit"])
        first = s.commands[0]
        typing = (first.t_enter - first.t_start) / (first.keystrokes - 1)
        self.assertAlmostEqual(typing, 0.12, delta=0.01)   # spikeA.py typed one key per 0.12 s
        self.assertIsNotNone(s.commands[0].output_end)


class ParseExecTest(unittest.TestCase):
    META = dict(META, mode="exec", started_epoch=2000.0)

    def test_exec_log_groups_channels_by_connection(self):
        lines = [json.dumps({"t_start": 2000.0, "t_end": 2000.5, "exit": 0, "cmd": "whoami"}),
                 json.dumps({"t_start": 2001.0, "t_end": 2001.2, "exit": 1, "cmd": "sudo -l"}),
                 json.dumps({"t_start": 2003.0, "t_end": 2004.0, "exit": 0, "cmd": "id"})]
        s = parse_exec(self.META, lines)
        self.assertEqual(s.mode, "exec")
        self.assertEqual([c.text for c in s.commands], ["whoami", "sudo -l", "id"])
        c = s.commands[1]
        self.assertAlmostEqual(c.t_start, 1.0)
        self.assertEqual(c.t_enter, c.t_start)
        self.assertAlmostEqual(c.output_end, 1.2)
        self.assertEqual((c.keystrokes, c.backspaces), (0, 0))
        self.assertEqual([c.index for c in s.commands], [0, 1, 2])

    def test_truncated_exec_log(self):
        lines = [json.dumps({"t_start": 2000.0, "t_end": 2000.5, "exit": 0, "cmd": "ls"}),
                 '{"t_start": 2001.0, "cmd": "cat /etc/pas',   # cut mid-write
                 json.dumps({"t_start": 2002.0, "cmd": "id"})]  # no t_end
        s = parse_exec(self.META, lines)
        self.assertEqual([c.text for c in s.commands], ["ls", "id"])
        self.assertIsNone(s.commands[-1].output_end)

    def test_start_and_end_lines_merge(self):
        lines = [json.dumps({"t_start": 2000.0, "t_end": None, "exit": None, "cmd": "id"}),
                 json.dumps({"t_start": 2001.0, "t_end": None, "exit": None, "cmd": "sleep 99"}),   # killed
                 json.dumps({"t_start": 2000.0, "t_end": 2000.2, "exit": 0, "cmd": "id"}),
                 json.dumps({"t_start": 2003.0, "t_end": 2003.5, "exit": 0, "cmd": "id"})]          # old format
        s = parse_exec(self.META, lines)
        got = [(c.text, c.t_start, None if c.output_end is None else round(c.output_end, 6)) for c in s.commands]
        self.assertEqual(got, [("id", 0.0, 0.2), ("sleep 99", 1.0, None), ("id", 3.0, 3.5)])

    def test_overlapping_channels_sorted_by_start(self):
        # the wrapper appends a line when a command ENDS, so a long command started first is logged last
        lines = [json.dumps({"t_start": 2001.0, "t_end": 2001.2, "exit": 0, "cmd": "id"}),
                 json.dumps({"t_start": 2000.0, "t_end": 2003.0, "exit": 0, "cmd": "sleep 3"}),
                 json.dumps({"t_start": "nan", "t_end": 2003.0, "exit": 0, "cmd": "bad"})]
        s = parse_exec(self.META, lines)
        self.assertEqual([c.text for c in s.commands], ["sleep 3", "id"])
        self.assertEqual([c.index for c in s.commands], [0, 1])


class FixtureAndDirTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_fixture_round_trip(self):
        s = parse_pty(META, *build(typed("ls\r") + [("O", 0.1, b"x\r\n")] + typed("id\r")))
        s = Session(**{**s.__dict__, "label": "owner"})
        path = os.path.join(self.tmp, "s.json")
        save_fixture(s, path)
        self.assertEqual(load_fixture(path), s)

    def test_load_dir_reads_pty_and_exec_and_skips_broken(self):
        inp, out, tm = build(typed("ls\r"))
        base = os.path.join(self.tmp, "100-deploy-1")
        for ext, data in ((".in", inp), (".out", out), (".tm", tm.encode())):
            with open(base + ext, "wb") as f:
                f.write(data)
        with open(base + ".meta.json", "w") as f:
            json.dump(dict(META, session_id="100-deploy-1", started_epoch=100.0), f)
        ebase = os.path.join(self.tmp, "exec-agentlab-x")
        with open(ebase + ".meta.json", "w") as f:
            json.dump(dict(META, session_id="exec-agentlab-x", mode="exec", started_epoch=50.0), f)
        with open(ebase + ".exec.jsonl", "w") as f:
            f.write(json.dumps({"t_start": 50.0, "t_end": 50.1, "exit": 0, "cmd": "whoami"}) + "\n")
        with open(os.path.join(self.tmp, "broken.meta.json"), "w") as f:
            f.write("{not json")
        with open(os.path.join(self.tmp, "nofiles.meta.json"), "w") as f:
            json.dump(dict(META, session_id="nofiles"), f)
        sessions = load_dir(self.tmp)
        self.assertEqual([s.session_id for s in sessions], ["exec-agentlab-x", "100-deploy-1"])  # by start time
        self.assertTrue(all(math.isfinite(c.t_start) for s in sessions for c in s.commands))


if __name__ == "__main__":
    unittest.main()
