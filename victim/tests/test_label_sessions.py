import csv
import json
import os
import shutil
import sys
import tempfile
import unittest
from collections import Counter

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from label_sessions import (ACCOUNT_LABELS_FROM, ALIGNED_WINDOW_S, CSV_FIELDS, CSV_NAME, EXCLUDED_NAME, SKEW_SEARCH_S,
                            RUN_FIXES_NAME, TYPISTS_NAME, account_label, clock_offset, estimate_offset, framework_of, main, migrate_v1,
                            read_excluded, read_typists, run_of, shift_ledger, write_labelled)
from sessions import Command, Session, load_fixture, save_fixture

SESSIONS = os.path.join(HERE, "..", "logs", "sessions")
V1_CSV = os.path.join(HERE, "data", "labels_v1.csv")
NEW = ACCOUNT_LABELS_FROM + 60
V1_FIELDS = ("session_id", "label", "run_id", "user", "src_ip", "started_epoch", "mode", "n_commands", "fixture")


def sess(sid, user="testuser", ip="192.168.56.20", start=1000.0, label=None, mode=None, n=1):
    cmds = tuple(Command(index=i, text="id", t_start=float(i), t_enter=float(i), output_end=i + 0.01, keystrokes=0,
                         backspaces=0) for i in range(n))
    mode = mode or ("pty" if user in ("intruder", "deploy") else "exec")      # people type, bots exec
    return Session(session_id=sid, user=user, src_ip=ip, src_port=5000, started_epoch=start,
                   mode=mode, commands=cmds, label=label)


def run(label, user="testuser", t_start=1000.0, t_end=1030.0, run_id="r1", tool="t"):
    return {"run_id": run_id, "label": label, "tool": tool, "user": user, "src_ip": "192.168.56.20",
            "t_start": t_start, "t_end": t_end, "notes": ""}


def rows(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def write_csv(path, fields, data):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        w.writerows(data)


class TestAccountLabel(unittest.TestCase):
    def test_account_label_without_ledger(self):
        self.assertEqual(account_label(sess("a", user="intruder", ip="10.1.2.3", start=NEW)), ("human", "account"))
        self.assertEqual(account_label(sess("b", user="testuser", start=NEW)), ("script", "account"))
        self.assertEqual(account_label(sess("c", user="agentlab", start=NEW)), ("ai_agent", "account"))

    def test_deploy_is_human(self):
        self.assertEqual(account_label(sess("d", user="deploy", ip="192.168.56.1", start=NEW))[0], "human")

    def test_human_account_exec_not_labelled(self):
        # ssh deploy@victim cmd, scp, a cron job: automation from a person's account is not a person typing
        for u in ("deploy", "intruder"):
            self.assertEqual(account_label(sess("x", user=u, start=NEW, mode="exec")), (None, ""))
        self.assertEqual(account_label(sess("y", user="testuser", start=NEW, mode="pty")), ("script", "account"))

    def test_no_label_before_cutover_or_unknown_account(self):
        self.assertEqual(account_label(sess("e", user="intruder", start=ACCOUNT_LABELS_FROM - 1)), (None, ""))
        for u in ("backup-svc", "kali", "root"):
            self.assertEqual(account_label(sess("f", user=u, start=NEW)), (None, ""))


class TestRunId(unittest.TestCase):
    """The ledger is kept only to group sessions of one run (training splits by run_id)."""

    def test_run_id_is_latest_run_started_before_session(self):
        ledger = [run("script", t_start=1000.0, t_end=1010.0, run_id="A"),
                  run("script", t_start=1011.0, t_end=1020.0, run_id="B")]
        ss = [sess("in-b", start=1013.0), sess("in-a", start=1005.0), sess("before-a", start=998.0),
              sess("other", user="deploy", ip="192.168.56.1", start=5000.0)]
        self.assertEqual([run_of(s, ledger) for s in ss], ["B", "A", "A", ""])

    def test_legacy_owner_jobs_runs_still_give_run_ids(self):
        ledger = [run("owner", user="deploy", run_id="J", tool="owner_jobs:health"),
                  run("owner", user="deploy", t_start=2000.0, t_end=2030.0, run_id="P", tool="playbook"),
                  {"label": "script"}, None, ["x"], run("script", t_start="x"), run("human", t_start="-inf", t_end="inf")]
        self.assertEqual(run_of(sess("j", user="deploy", start=1005.0), ledger), "J")
        self.assertEqual(run_of(sess("p", user="deploy", start=2005.0), ledger), "")    # not owner_jobs: dropped

    def test_skewed_attacker_clock_is_estimated_and_corrected(self):
        # seen live: Kali's clock (no NTP) ran 4.4 s behind the victim. Back-to-back runs ~1 s apart then
        # land each session in the NEXT run's window.
        skew, ledger, ss = 4.4, [], []
        t = 1000.0
        for i in range(12):
            ledger.append(run("script", t_start=t, t_end=t + 3.0, run_id=f"r{i}"))
            ss.append(sess(f"s{i}", start=t + 0.3 + skew))
            t += 4.0
        off = estimate_offset(ss, ledger)
        self.assertTrue(1.5 < off < 5.0, off)
        fixed = shift_ledger(ledger, off)
        self.assertEqual([run_of(s, fixed, ALIGNED_WINDOW_S) for s in ss], [r["run_id"] for r in ledger])

    def test_skew_longer_than_the_run_spacing_needs_the_measured_skew(self):
        skew, ledger, ss = 9.0, [], []
        for i in range(12):
            t = 1000.0 + 4.0 * i
            ledger.append(run("script", t_start=t, t_end=t + 3.0, run_id=f"r{i}"))
            ss.append(sess(f"s{i}", start=t + 0.3 + skew))
        off = estimate_offset(ss, ledger, lo=skew - SKEW_SEARCH_S, hi=skew + SKEW_SEARCH_S)
        fixed = shift_ledger(ledger, off)
        self.assertEqual([run_of(s, fixed, ALIGNED_WINDOW_S) for s in ss], [r["run_id"] for r in ledger])

    def test_offset_estimate_is_zero_when_clocks_agree(self):
        ledger = [run("script", t_start=1000.0 + 10 * i, t_end=1005.0 + 10 * i, run_id=str(i)) for i in range(5)]
        ss = [sess(str(i), start=1001.0 + 10 * i) for i in range(5)]
        self.assertAlmostEqual(estimate_offset(ss, ledger), 0.0, delta=0.3)
        self.assertEqual(estimate_offset([], ledger), 0.0)

    def test_clock_offset_median(self):
        ledger = [run("script", t_start=1000.0, run_id="a"), run("script", t_start=2000.0, run_id="b"),
                  run("script", t_start=3000.0, run_id="c")]
        ss = [sess("a", start=1002.0), sess("b", start=2003.0), sess("c", start=3001.0)]
        self.assertAlmostEqual(clock_offset(ss, ledger), 2.0)
        self.assertIsNone(clock_offset([], ledger))


class TestMain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.out = os.path.join(self.tmp, "out")
        self.rec = os.path.join(self.tmp, "rec")
        os.makedirs(self.out)
        os.makedirs(self.rec)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def fixture(self, s):
        save_fixture(s, os.path.join(self.rec, s.session_id + ".json"))

    def main(self, *extra):
        main(["--fixtures", os.path.join(self.rec, "*.json"), "--out", self.out, *extra])
        return rows(os.path.join(self.out, CSV_NAME))

    def test_cli_takes_a_measured_skew_per_ledger(self):
        led = os.path.join(self.tmp, "kali.jsonl")
        with open(led, "w") as f:
            for i in range(6):
                t = NEW + 4.0 * i
                f.write(json.dumps(run("script", t_start=t, t_end=t + 3.0, run_id=f"r{i}")) + "\n")
        for i in range(6):
            self.fixture(sess(f"s{i}", start=NEW + 4.0 * i + 9.3))
        got = {r["session_id"]: (r["label"], r["label_source"], r["run_id"])
               for r in self.main("--ledger", led, "--clock-skew", f"{led}=9")}
        self.assertEqual(got, {f"s{i}": ("script", "account", f"r{i}") for i in range(6)})

    def test_excluded_never_written(self):
        write_csv(os.path.join(self.out, CSV_NAME), CSV_FIELDS, [])
        write_csv(os.path.join(self.out, EXCLUDED_NAME), ("session_id", "reason"),
                  [{"session_id": "x", "reason": "connection test"}])
        self.fixture(sess("x", user="intruder", start=NEW))
        self.fixture(sess("y", user="intruder", start=NEW + 1))
        self.assertEqual([r["session_id"] for r in self.main()], ["y"])
        self.assertFalse(os.path.exists(os.path.join(self.out, "x.json")))

    def test_main_keeps_frozen_rows(self):
        old = sess("old", start=1000.0, label="script")
        save_fixture(old, os.path.join(self.out, "old.json"))
        frozen = {"session_id": "old", "label": "script", "label_source": "ledger", "source": "lab", "run_id": "r9",
                  "user": "testuser", "src_ip": "192.168.56.20", "started_epoch": "1000.000", "mode": "exec",
                  "n_commands": "1", "fixture": "old.json"}
        write_csv(os.path.join(self.out, CSV_NAME), CSV_FIELDS, [frozen])
        with open(os.path.join(self.out, "old.json"), "rb") as f:
            before = f.read()
        self.fixture(sess("new", user="intruder", ip="10.1.2.3", start=NEW))
        got = {r["session_id"]: r for r in self.main()}
        self.assertEqual({k: got["old"][k] for k in frozen}, frozen)       # Block 4 columns are refilled, the rest kept
        with open(os.path.join(self.out, "old.json"), "rb") as f:
            self.assertEqual(f.read(), before)
        n = got["new"]
        self.assertEqual((n["label"], n["label_source"], n["source"], n["run_id"]), ("human", "account", "lab", ""))
        self.assertEqual(load_fixture(os.path.join(self.out, n["fixture"])).label, "human")

    def test_excluded_after_first_write_is_removed(self):
        write_csv(os.path.join(self.out, CSV_NAME), CSV_FIELDS, [])
        self.fixture(sess("y", user="intruder", start=NEW))
        fixture = self.main()[0]["fixture"]
        write_csv(os.path.join(self.out, EXCLUDED_NAME), ("session_id", "reason"),
                  [{"session_id": "y", "reason": "live check"}])
        self.assertEqual(self.main(), [])
        self.assertFalse(os.path.exists(os.path.join(self.out, fixture)))

    def test_account_row_refreshed_from_newer_recording(self):
        # recordings copied while a session was still open: the next run must see the whole session
        write_csv(os.path.join(self.out, CSV_NAME), CSV_FIELDS, [])
        self.fixture(sess("y", user="intruder", start=NEW, n=1))
        self.assertEqual(self.main()[0]["n_commands"], "1")
        self.fixture(sess("y", user="intruder", start=NEW, n=3))
        got = self.main()
        self.assertEqual([(r["session_id"], r["n_commands"]) for r in got], [("y", "3")])
        self.assertEqual(len(load_fixture(os.path.join(self.out, got[0]["fixture"])).commands), 3)

    def test_main_leaves_old_unledgered_sessions_out(self):
        write_csv(os.path.join(self.out, CSV_NAME), CSV_FIELDS, [])
        self.fixture(sess("pre", user="deploy", start=ACCOUNT_LABELS_FROM - 10))
        self.assertEqual(self.main(), [])

    def test_main_refuses_v1_csv(self):
        write_csv(os.path.join(self.out, CSV_NAME), V1_FIELDS, [])
        with self.assertRaises(SystemExit) as cm:
            self.main()
        self.assertIn("--migrate-v1", str(cm.exception.code))

    def test_missing_ledger_is_a_clean_error(self):
        with self.assertRaises(SystemExit) as cm:
            main(["--ledger", os.path.join(self.tmp, "nope.jsonl"), "--out", self.out])
        self.assertEqual(cm.exception.code, 2)


class TestWrite(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def row(self, s, label):
        return {"session": s, "label": label, "label_source": "account", "source": "lab", "run_id": ""}

    def test_write_labelled_fixtures_and_csv(self):
        csv_path = write_labelled([self.row(sess("a/b c", start=NEW), "script")], self.tmp)
        got = rows(csv_path)
        self.assertEqual([(r["session_id"], r["label"], r["label_source"]) for r in got], [("a/b c", "script", "account")])
        self.assertEqual(load_fixture(os.path.join(self.tmp, got[0]["fixture"])).label, "script")
        with open(csv_path, "rb") as f:
            self.assertNotIn(b"\r\n", f.read())             # same bytes on Windows and the victim

    def test_fixture_names_never_collide(self):
        csv_path = write_labelled([self.row(sess("a/b"), "script"), self.row(sess("a_b", start=1001.0), "human")],
                                  self.tmp)
        got = rows(csv_path)
        self.assertEqual(len({r["fixture"] for r in got}), 2)
        for r in got:
            self.assertEqual(load_fixture(os.path.join(self.tmp, r["fixture"])).session_id, r["session_id"])


class TestMigrateV1(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.led = os.path.join(self.tmp, "ledger.jsonl")
        with open(self.led, "w") as f:
            for r in (run("owner", user="deploy", run_id="J", tool="owner_jobs:health"),
                      run("script", run_id="B", tool="bot_session:recon"),
                      run("owner", user="deploy", run_id="P", tool="playbook")):
                f.write(json.dumps(r) + "\n")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def v1(self, *specs):
        data = []
        for sid, label, run_id, user in specs:
            save_fixture(sess(sid, user=user, label=label), os.path.join(self.tmp, sid + ".json"))
            data.append({"session_id": sid, "label": label, "run_id": run_id, "user": user, "src_ip": "192.168.56.1",
                         "started_epoch": "1000.000", "mode": "exec", "n_commands": "1", "fixture": sid + ".json"})
        write_csv(os.path.join(self.tmp, CSV_NAME), V1_FIELDS, data)

    def test_migrate_v1_maps_owner_jobs(self):
        self.v1(("job", "owner", "J", "deploy"), ("bot", "script", "B", "testuser"), ("test", "owner", "", "deploy"))
        write_csv(os.path.join(self.tmp, EXCLUDED_NAME), ("session_id", "reason"),
                  [{"session_id": "test", "reason": "connection test"}])
        self.assertEqual(migrate_v1(self.tmp, [self.led]), {"script": 2})
        got = {r["session_id"]: (r["label"], r["label_source"], r["source"]) for r in rows(os.path.join(self.tmp, CSV_NAME))}
        self.assertEqual(got, {"job": ("script", "ledger:owner_jobs", "lab"), "bot": ("script", "ledger", "lab")})
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "test.json")))
        self.assertEqual(load_fixture(os.path.join(self.tmp, "job.json")).label, "script")
        with open(os.path.join(self.tmp, CSV_NAME), "rb") as f:
            first = f.read()
        self.assertEqual(migrate_v1(self.tmp, [self.led]), {"script": 2})     # second call: no-op
        with open(os.path.join(self.tmp, CSV_NAME), "rb") as f:
            self.assertEqual(f.read(), first)

    def test_migrate_v1_refuses_unknown_owner(self):
        self.v1(("typed", "owner", "P", "deploy"))
        with self.assertRaisesRegex(ValueError, "typed"):
            migrate_v1(self.tmp, [self.led])


class TestRealMigration(unittest.TestCase):
    def test_migration_keeps_every_v1_session(self):
        v1, v2, ex = rows(V1_CSV), rows(os.path.join(SESSIONS, CSV_NAME)), read_excluded(SESSIONS)
        old = [r for r in v2 if float(r["started_epoch"]) < ACCOUNT_LABELS_FROM]
        self.assertEqual({r["session_id"] for r in v1} - set(ex), {r["session_id"] for r in old})
        by = {r["session_id"]: r for r in v2}
        for r in v1:
            if r["session_id"] in ex:
                continue
            want = ("script", "ledger:owner_jobs") if r["label"] == "owner" else (r["label"], "ledger")
            got = by[r["session_id"]]
            self.assertEqual((got["label"], got["label_source"], got["source"]), (*want, "lab"))
            self.assertEqual(load_fixture(os.path.join(SESSIONS, got["fixture"])).label, want[0])
        self.assertEqual(Counter(r["label"] for r in old), {"script": 81, "ai_agent": 47})


if __name__ == "__main__":
    unittest.main()


class TestFrameworkModelTypist(unittest.TestCase):
    """Block 4: labels.csv says which framework/model made a session and who typed it (held-out tests in Block 5)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.out = os.path.join(self.tmp, "out")
        self.rec = os.path.join(self.tmp, "rec")
        os.makedirs(self.out)
        os.makedirs(self.rec)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_framework_of(self):
        self.assertEqual(framework_of("hackingBuddyGPT:ollama:qwen2.5-coder:7b:p3"), ("hackingbuddygpt", "qwen2.5-coder:7b"))
        self.assertEqual(framework_of("mini-swe-agent:omniroute:groq/openai/gpt-oss-120b:m1"),
                         ("mini-swe-agent", "groq/openai/gpt-oss-120b"))
        self.assertEqual(framework_of("hackingBuddyGPT:ollama:qwen2.5-coder:7b"), ("hackingbuddygpt", "qwen2.5-coder:7b"))
        self.assertEqual(framework_of("bot_session:recon:exec"), ("bot_session", ""))
        self.assertEqual(framework_of("owner_jobs:backup"), ("owner_jobs", ""))
        self.assertEqual(framework_of(""), ("", ""))

    def write_typists(self, data):
        write_csv(os.path.join(self.out, TYPISTS_NAME), ("session_id", "typist"), data)

    def test_typist_from_typists_csv(self):
        self.write_typists([{"session_id": "h1", "typist": "t2"}])
        self.assertEqual(read_typists(self.out), {"h1": "t2"})
        self.assertEqual(read_typists(self.rec), {})

    def test_typist_rejects_names(self):
        self.write_typists([{"session_id": "h1", "typist": "Ayse"}])
        with self.assertRaises(ValueError) as cm:
            read_typists(self.out)
        self.assertIn(TYPISTS_NAME, str(cm.exception))

    def test_frozen_rows_gain_new_columns(self):
        # a frozen v2 csv from Block 3 (no framework/model/typist) plus one new typed human session
        old = sess("a1", user="agentlab", start=1000.0, label="ai_agent")
        save_fixture(old, os.path.join(self.out, "a1.json"))
        v2_fields = CSV_FIELDS[:CSV_FIELDS.index("fixture") + 1]
        frozen = {"session_id": "a1", "label": "ai_agent", "label_source": "ledger", "source": "lab", "run_id": "r1",
                  "user": "agentlab", "src_ip": "192.168.56.20", "started_epoch": "1000.000", "mode": "exec",
                  "n_commands": "1", "fixture": "a1.json"}
        write_csv(os.path.join(self.out, CSV_NAME), v2_fields, [frozen])
        led = os.path.join(self.tmp, "ledger.jsonl")
        with open(led, "w") as f:
            f.write(json.dumps(run("ai_agent", user="agentlab", run_id="r1",
                                   tool="hackingBuddyGPT:omniroute:groq/openai/gpt-oss-120b:p2")) + "\n")
        save_fixture(sess("h1", user="intruder", start=NEW, n=2), os.path.join(self.rec, "h1.json"))
        self.write_typists([{"session_id": "h1", "typist": "t1"}])
        main(["--fixtures", os.path.join(self.rec, "*.json"), "--ledger", led, "--out", self.out])
        got = {r["session_id"]: r for r in rows(os.path.join(self.out, CSV_NAME))}
        self.assertEqual((got["a1"]["framework"], got["a1"]["model"], got["a1"]["typist"]),
                         ("hackingbuddygpt", "groq/openai/gpt-oss-120b", ""))
        self.assertEqual({k: got["a1"][k] for k in v2_fields}, frozen)        # everything else untouched
        self.assertEqual((got["h1"]["label"], got["h1"]["framework"], got["h1"]["typist"]), ("human", "", "t1"))

    def test_run_fixes_correct_a_frozen_run_id(self):
        # 2026-11-28: the victim clock was 27 h off, so gpt-oss sessions were matched to an older GLM run;
        # run_fixes.csv corrects the run id of a frozen row (label untouched) and model follows the new run
        old = sess("c1", user="agentlab", start=1000.0, label="ai_agent")
        save_fixture(old, os.path.join(self.out, "c1.json"))
        frozen = {"session_id": "c1", "label": "ai_agent", "label_source": "ledger", "source": "lab", "run_id": "glm",
                  "user": "agentlab", "src_ip": "192.168.56.20", "started_epoch": "1000.000", "mode": "exec",
                  "n_commands": "1", "fixture": "c1.json"}
        write_csv(os.path.join(self.out, CSV_NAME), CSV_FIELDS, [frozen])
        led = os.path.join(self.tmp, "ledger.jsonl")
        with open(led, "w") as f:
            f.write(json.dumps(run("ai_agent", run_id="glm", tool="hackingBuddyGPT:omniroute:auto/glm:p2")) + "\n")
            f.write(json.dumps(run("ai_agent", run_id="oss", tool="hackingBuddyGPT:omniroute:groq/openai/gpt-oss-120b:p1")) + "\n")
        write_csv(os.path.join(self.out, RUN_FIXES_NAME), ("session_id", "run_id", "reason"),
                  [{"session_id": "c1", "run_id": "oss", "reason": "run log shows the command"}])
        main(["--fixtures", os.path.join(self.rec, "*.json"), "--ledger", led, "--out", self.out])
        got = rows(os.path.join(self.out, CSV_NAME))[0]
        self.assertEqual((got["label"], got["run_id"], got["model"]), ("ai_agent", "oss", "groq/openai/gpt-oss-120b"))

