import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from dataset_stats import (LIMITS, MIN_HUMAN_DAYS, MIN_OWNER_HUMAN, MIN_TYPISTS, TARGETS, check_targets, compute, label_sources,
                           load_external, load_labelled, load_rows, main, render)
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
        self.assertEqual(TARGETS, {"script": (40, None), "human": (6, None), "ai_agent": (75, None)})   # Block 4
        self.assertEqual((MIN_HUMAN_DAYS, MIN_OWNER_HUMAN, MIN_TYPISTS), (3, 3, 1))   # one typist (student, 12-02)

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
        self.assertIn("human: 3 typed sessions (deploy 1, intruder 2) on 2 day(s); target 6+ on ≥ 3 days, "
                      "≥ 3 from deploy", md)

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


T0 = 1_800_000_000.0


def meta(framework="", model="", typist=""):
    return {"framework": framework, "model": model, "typist": typist}


def full_set():
    """A set that meets every Block 4 target (checked by test_all_met_returns_empty)."""
    ss, m = [], {}
    def add(s, **kw):
        ss.append(s)
        m[s.session_id] = meta(**kw)
    for i in range(40):
        add(sess(f"s{i}", "script", T0, [0.0, 1.0], user="testuser"))
    for i in range(12):
        user = "deploy" if i < 3 else "intruder"
        add(sess(f"h{i}", "human", T0 + (i % 3) * DAY, [0.0, 5.0], user=user, mode="pty"), typist="t1" if i < 8 else "t2")
    plan = ([("hackingbuddygpt", "qwen2.5-coder:7b")] * 40 + [("hackingbuddygpt", "groq/openai/gpt-oss-120b")] * 6
            + [("hackingbuddygpt", "openrouter/nvidia/nemotron")] * 5
            + [("mini-swe-agent", "qwen2.5-coder:7b")] * 8 + [("mini-swe-agent", "groq/openai/gpt-oss-120b")] * 8
            + [("mini-swe-agent", "openrouter/nvidia/nemotron")] * 8)
    for i, (fw, model) in enumerate(plan):
        add(sess(f"a{i}", "ai_agent", T0, [0.0, 1.0], user="agentlab", mode="pty" if fw == "mini-swe-agent" else "exec"),
            framework=fw, model=model)
    external = [{"name": "cowrie_zenodo21260400", "label": "script", "sessions": 300, "commands": 900, "licence": "CC BY 4.0"},
                {"name": "durand_ctf", "label": "human", "sessions": 839, "commands": 5000, "licence": "CC0-1.0"},
                {"name": "svabensky", "label": "human", "sessions": 352, "commands": 16000, "licence": "CC BY 4.0"}]
    return ss, m, external


class TestBlock4Targets(unittest.TestCase):
    def st(self, ss=None, m=None, ext=None):
        a, b, c = full_set()
        return compute(a if ss is None else ss, meta=b if m is None else m, external=c if ext is None else ext)

    def test_all_met_returns_empty(self):
        self.assertEqual(check_targets(self.st()), [])

    def test_targets_need_two_frameworks(self):
        ss, m, ext = full_set()
        keep = [s for s in ss if m[s.session_id]["framework"] != "mini-swe-agent"]
        msgs = check_targets(compute(keep, meta=m, external=ext))
        self.assertTrue(any("framework" in x for x in msgs), msgs)

    def test_targets_need_crossed_models(self):
        ss, m, ext = full_set()
        keep = [s for s in ss if m[s.session_id]["model"] != "openrouter/nvidia/nemotron"
                or m[s.session_id]["framework"] == "mini-swe-agent"]     # nemotron now only in one framework
        msgs = check_targets(compute(keep, meta=m, external=ext))
        self.assertTrue(any("both frameworks" in x for x in msgs), msgs)

    def test_targets_need_a_known_typist(self):
        # one typist is enough (the student types alone), but every human session must name who typed it
        ss, m, ext = full_set()
        one = {k: dict(v, typist="t1" if v["typist"] else "") for k, v in m.items()}
        self.assertEqual(check_targets(compute(ss, meta=one, external=ext)), [])
        none = {k: dict(v, typist="") for k, v in m.items()}
        msgs = check_targets(compute(ss, meta=none, external=ext))
        self.assertTrue(any("typist" in x for x in msgs), msgs)

    def test_targets_need_external_bots(self):
        ss, m, ext = full_set()
        msgs = check_targets(compute(ss, meta=m, external=[e for e in ext if e["label"] != "script"]))
        self.assertTrue(any("external bot" in x for x in msgs), msgs)

    def test_render_has_new_sections_and_limits(self):
        md = render(self.st(), figure=None)
        for head in ("## Frameworks and models", "## Typists", "## External data (held out)", "## Limits"):
            self.assertIn(head, md)
        for sentence in LIMITS:
            self.assertIn(sentence, md)
        self.assertIn("| mini-swe-agent | openrouter/nvidia/nemotron | 8 | 8 | 0 |", md)
        self.assertIn("| durand_ctf | human | 839 | 5000 | CC0-1.0 |", md)

    def test_load_rows_and_external(self):
        tmp = tempfile.mkdtemp()
        try:
            s = sess("x1", "ai_agent", T0, [0.0, 1.0], user="agentlab")
            write_labelled([{"session": s, "label": "ai_agent", "label_source": "account", "source": "lab", "run_id": "r",
                             "framework": "mini-swe-agent", "model": "m", "typist": ""}], os.path.join(tmp, "lab"))
            self.assertEqual(load_rows(os.path.join(tmp, "lab"))["x1"]["framework"], "mini-swe-agent")
            ext = os.path.join(tmp, "external", "durand_ctf")
            write_labelled([{"session": sess("d1", "human", T0, [0.0, 1.0, 2.0]), "label": "human",
                             "label_source": "external:durand_ctf", "source": "external", "run_id": ""}], ext)
            with open(os.path.join(ext, "SOURCE.md"), "w", encoding="utf-8") as f:
                f.write("- Source: x, licence **CC0-1.0**\n")
            self.assertEqual(load_external(os.path.join(tmp, "external")),
                             [{"name": "durand_ctf", "label": "human", "sessions": 1, "commands": 3, "licence": "CC0-1.0"}])
        finally:
            shutil.rmtree(tmp)

    def test_strict_exit_code(self):
        tmp = tempfile.mkdtemp()
        try:
            write_labelled([{"session": sess("a", "script", T0, [0.0, 1.0]), "label": "script",
                             "label_source": "ledger", "source": "lab", "run_id": ""}], tmp)
            out = os.path.join(tmp, "d.md")
            self.assertEqual(main(["--sessions", tmp, "--out", out, "--external", os.path.join(tmp, "none")]), 0)
            self.assertEqual(main(["--sessions", tmp, "--out", out, "--external", os.path.join(tmp, "none"), "--strict"]), 1)
        finally:
            shutil.rmtree(tmp)

