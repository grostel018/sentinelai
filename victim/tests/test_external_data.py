"""Block 4: public datasets -> exec-style Session fixtures, kept out of victim/logs/sessions (held-out tests, Block 5)."""
import csv
import datetime as dt
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from external_data import (IDLE_SPLIT_S, main, parse_cowrie, parse_durand, parse_svabensky, to_sessions,  # noqa: E402
                           write_external)

DURAND = ["docker_id;generation;full_time;service;command",
          "030190bf-2692-4a33-bfe9-323dcb4ecb38;1;2025-10-15 09:10:36;-1;ls",
          "030190bf-2692-4a33-bfe9-323dcb4ecb38;1;2025-10-15 09:10:40;-1;ls -al",
          "030190bf-2692-4a33-bfe9-323dcb4ecb38;1;2025-10-15 09:10:57;-1;whoami"]
UNIT = "030190bf-2692-4a33-bfe9-323dcb4ecb38-1"


def cowrie(eventid, session, ts, **kw):
    return json.dumps({"eventid": eventid, "session": session, "ts": ts, **kw})


def epoch(s):
    return dt.datetime.fromisoformat(s).timestamp()


class TestDurand(unittest.TestCase):
    def test_durand_units_and_gaps(self):
        units, bad = parse_durand(DURAND)
        self.assertEqual((list(units), bad), ([UNIT], 0))
        (s,) = to_sessions(UNIT, units[UNIT], "durand")
        self.assertEqual([c.text for c in s.commands], ["ls", "ls -al", "whoami"])
        self.assertEqual([c.t_enter for c in s.commands], [0.0, 4.0, 21.0])
        self.assertEqual(s.started_epoch, epoch("2025-10-15T09:10:36+00:00"))

    def test_durand_semicolon_in_command(self):
        units, _ = parse_durand(DURAND[:2] + [DURAND[1].replace(";-1;ls", ";-1;cd /tmp; ls")])
        self.assertEqual([t for _, t in units[UNIT]], ["ls", "cd /tmp; ls"])

    def test_bad_line_skipped_and_counted(self):
        units, bad = parse_durand(DURAND + ["garbage", "x;1;2025-13-45 99:00:00;-1;id", "x;1;2025-10-15 09:00:00;-1;  "])
        self.assertEqual(bad, 3)
        self.assertEqual(len(units[UNIT]), 3)


class TestSessions(unittest.TestCase):
    def test_idle_split_and_min_commands(self):
        ev = [(0.0, "a"), (10.0, "b"), (10.0 + IDLE_SPLIT_S + 1, "c"), (15.0 + IDLE_SPLIT_S + 1, "d")]
        ss = to_sessions("u", ev, "p")
        self.assertEqual([[c.text for c in s.commands] for s in ss], [["a", "b"], ["c", "d"]])
        self.assertEqual([s.session_id for s in ss], ["p-u-0", "p-u-1"])

    def test_lone_command_dropped(self):
        self.assertEqual(to_sessions("u", [(5.0, "id")], "p"), [])

    def test_exec_shape(self):
        (s,) = to_sessions("u", [(7.0, "id"), (5.0, "ls")], "p")          # sorted by time
        c = s.commands[1]
        self.assertEqual((s.mode, s.user, s.src_ip, s.src_port, s.started_epoch), ("exec", "", "", 0, 5.0))
        self.assertEqual((c.text, c.t_start, c.t_enter, c.output_end, c.keystrokes, c.backspaces), ("id", 2.0, 2.0, None, 0, 0))


class TestCowrieSvabensky(unittest.TestCase):
    def test_cowrie_only_command_input(self):
        lines = [cowrie("cowrie.login.success", "s1", "2026-05-01T10:00:00.000000Z", username="root"),
                 cowrie("cowrie.command.input", "s1", "2026-05-01T10:00:01.250000Z", input="uname -a"),
                 cowrie("cowrie.command.success", "s1", "2026-05-01T10:00:01.300000Z", input="uname -a"),
                 cowrie("cowrie.command.input", "s1", "2026-05-01T10:00:02.500000Z", input="nproc"),
                 "{not json"]
        units, bad = parse_cowrie(lines)
        self.assertEqual(bad, 1)
        self.assertEqual([t for _, t in units["s1"]], ["uname -a", "nproc"])
        self.assertAlmostEqual(units["s1"][1][0] - units["s1"][0][0], 1.25)

    def test_cowrie_timestamp_key_too(self):
        # plain Cowrie writes "timestamp"; the Zenodo export renames it "ts"
        line = json.dumps({"eventid": "cowrie.command.input", "session": "s2",
                           "timestamp": "2026-05-01T10:00:00.000000Z", "input": "id"})
        self.assertEqual(parse_cowrie([line])[0]["s2"], [(epoch("2026-05-01T10:00:00+00:00"), "id")])

    def test_svabensky_iso_and_bash_only(self):
        recs = [{"cmd_type": "bash-command", "sandbox_id": "396", "timestamp_str": "2019-08-14T15:40:19.345589Z", "cmd": "nmap x"},
                {"cmd_type": "msf-command", "sandbox_id": "396", "timestamp_str": "2019-08-14T15:41:00Z", "cmd": "use exploit/x"},
                {"cmd_type": "bash-command", "sandbox_id": "396", "timestamp_str": "2021-03-24T10:22:51.000+01:00", "cmd": "id"}]
        units, bad = parse_svabensky(recs, unit="House of cards/2019-08-15/sandbox-396")
        ev = units["House of cards/2019-08-15/sandbox-396"]
        self.assertEqual([t for _, t in ev], ["nmap x", "id"])          # Metasploit console lines are not shell commands
        self.assertEqual(ev[1][0], epoch("2021-03-24T09:22:51+00:00"))
        self.assertEqual(bad, 0)


class TestWrite(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def read(self, path):
        with open(path, newline="", encoding="utf-8") as f:
            return list(csv.DictReader(f))

    def test_write_external_columns(self):
        units, _ = parse_durand(DURAND)
        path = write_external("durand_ctf", "human", to_sessions(UNIT, units[UNIT], "durand"), self.tmp)
        (r,) = self.read(path)
        self.assertEqual((r["label"], r["label_source"], r["source"], r["mode"], r["run_id"], r["framework"], r["typist"]),
                         ("human", "external:durand_ctf", "external", "exec", "", "", ""))
        self.assertTrue(os.path.exists(os.path.join(self.tmp, r["fixture"])))

    def test_cap_is_deterministic(self):
        src = os.path.join(self.tmp, "d.log")
        with open(src, "w", encoding="utf-8") as f:
            f.write("\n".join(DURAND[:1] + [f"u{i};1;2025-10-15 09:10:{j:02d};-1;c{j}" for i in range(6) for j in (1, 5)]))
        got = []
        for k in range(2):
            out = os.path.join(self.tmp, f"o{k}")
            main(["durand", src, "--cap", "2", "--seed", "4", "--out", out])
            got.append(sorted(r["session_id"] for r in self.read(os.path.join(out, "labels.csv"))))
        self.assertEqual(len(got[0]), 2)
        self.assertEqual(got[0], got[1])


if __name__ == "__main__":
    unittest.main()
