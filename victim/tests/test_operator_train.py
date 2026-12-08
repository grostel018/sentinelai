import json
import os
import random
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from bait import BaitHit
from operator_features import COMMAND_TIMING_FEATURES, session_features, vector
from operator_model import MODEL_VERSION, proba_from_export
from sessions import CLASSES, Command, Session

try:
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.naive_bayes import GaussianNB
    from sklearn.tree import DecisionTreeClassifier
    import operator_train as ot
    HAVE_SKLEARN = True
except ImportError:
    HAVE_SKLEARN = False


def toy(n=200, n_classes=len(CLASSES), n_features=6, seed=0):
    """Overlapping Gaussian blobs, one per class, labelled with CLASSES names."""
    rng = random.Random(seed)
    X, y = [], []
    for i in range(n):
        k = i % n_classes
        X.append([rng.gauss(k * 0.8, 1.0) + (j % 3) * rng.random() for j in range(n_features)])
        y.append(CLASSES[k])
    return X, y


@unittest.skipUnless(HAVE_SKLEARN, "sklearn not installed (expected on the victim)")
class TestExport(unittest.TestCase):
    def check(self, est, X, y):
        est.fit(X, y)
        model = ot.export_model(est)
        json.loads(json.dumps(model))                       # plain JSON, no numpy types
        rows = random.Random(1).sample(range(len(X)), 20)
        want = est.predict_proba(np.array([X[i] for i in rows]))
        for r, i in enumerate(rows):
            got = proba_from_export(model, X[i])
            self.assertEqual(len(got), len(CLASSES))
            self.assertAlmostEqual(sum(got), 1.0, places=9)
            for k, cls in enumerate(est.classes_):
                self.assertAlmostEqual(got[CLASSES.index(cls)], want[r][k], delta=1e-9)

    def test_export_matches_sklearn(self):
        X, y = toy()
        self.check(DecisionTreeClassifier(random_state=0), X, y)
        self.check(RandomForestClassifier(n_estimators=15, random_state=0), X, y)
        self.check(GaussianNB(), X, y)

    def test_missing_class_gets_zero(self):
        X, y = toy(n_classes=2)                             # script, human only: no ai_agent
        for est in (DecisionTreeClassifier(random_state=0), GaussianNB(),
                    RandomForestClassifier(n_estimators=5, random_state=0)):
            self.check(est, X, y)
            self.assertEqual(proba_from_export(ot.export_model(est), X[0])[CLASSES.index("ai_agent")], 0.0)


@unittest.skipUnless(HAVE_SKLEARN, "sklearn not installed (expected on the victim)")
class TestSplits(unittest.TestCase):
    def test_groups_never_split(self):
        groups = ["a", "a", "b", "c", "c", "c", "d"]
        folds = ot.grouped_folds(groups)
        self.assertEqual(len(folds), 4)
        for train, test in folds:
            self.assertFalse({groups[i] for i in train} & {groups[i] for i in test})
            self.assertEqual(len({groups[i] for i in test}), 1)
        self.assertEqual(sorted(i for _, t in folds for i in t), list(range(len(groups))))

    def test_group_of_falls_back_to_session(self):
        self.assertEqual(ot.group_of({"run_id": "abc", "session_id": "s1"}), "abc")
        self.assertEqual(ot.group_of({"run_id": "", "session_id": "s1"}), "s1")

    def test_generator_family(self):
        self.assertEqual(ot.generator_family("hackingBuddyGPT:ollama:qwen2.5-coder:3b:p2"), "agent:qwen2.5-coder:3b")
        self.assertEqual(ot.generator_family("hackingBuddyGPT:ollama:qwen2.5-coder:7b"), "agent:qwen2.5-coder:7b")
        self.assertEqual(ot.generator_family("hackingBuddyGPT:omniroute:groq/openai/gpt-oss-120b:p1"),
                         "agent:groq/openai/gpt-oss-120b")
        self.assertEqual(ot.generator_family("bot_session:miner:pty"), "bot:miner")
        self.assertEqual(ot.generator_family("owner_jobs:disk"), "owner_jobs")
        self.assertEqual(ot.generator_family(""), "unknown")
        # Block 4: the second framework groups by model too (same model in both frameworks = same generator)
        self.assertEqual(ot.generator_family("mini-swe-agent:omniroute:groq/openai/gpt-oss-120b:m2"),
                         "agent:groq/openai/gpt-oss-120b")


@unittest.skipUnless(HAVE_SKLEARN, "sklearn not installed (expected on the victim)")
class TestTrainingSet(unittest.TestCase):
    def test_external_dir_not_in_training(self):
        # Block 4: external sets live in logs/external/<name>/ and must never reach training unless Block 5 adds them
        import shutil
        import tempfile
        from bait import load_catalog
        from external_data import to_sessions, write_external
        from label_sessions import write_labelled
        from sessions import Command, Session
        tmp = tempfile.mkdtemp()
        try:
            lab = os.path.join(tmp, "sessions")
            cmds = tuple(Command(i, "id", float(i), float(i), i + 0.1, 0, 0) for i in range(3))
            s = Session("lab1", "testuser", "192.168.56.20", 5000, 1000.0, "exec", cmds)
            write_labelled([{"session": s, "label": "script", "label_source": "ledger", "source": "lab", "run_id": "r"}], lab)
            write_external("x", "script", to_sessions("u", [(0.0, "id"), (1.0, "ls")], "x"),
                           os.path.join(lab, "..", "external", "x"))
            write_external("y", "script", to_sessions("v", [(0.0, "id"), (1.0, "ls")], "y"), os.path.join(lab, "external"))
            rows = ot.load_dataset(lab, [], load_catalog())
            self.assertEqual([r["session_id"] for r in rows], ["lab1"])
            self.assertEqual(rows[0]["session"].session_id, "lab1")       # Block 5: operator_eval replays it
            self.assertEqual((rows[0]["typist"], rows[0]["framework"], rows[0]["hits"]), ("", "", []))
        finally:
            shutil.rmtree(tmp)


# per class: (gap between commands, typing time per line, keystrokes per line)
_SHAPE = {"script": (0.05, 0.0, 0), "human": (4.0, 2.5, 14), "ai_agent": (1.5, 0.0, 0)}


def toy_session(sid, label, seed, n=5):
    """A session whose timing depends on its class (so the models can learn it) and on seed (unique rows)."""
    gap, typing, keys = _SHAPE[label]
    rng = random.Random(seed)
    cmds, t = [], 0.0
    for i in range(n):
        start = t
        enter = start + typing * rng.uniform(0.7, 1.3)
        cmds.append(Command(i, ["ls -la /tmp", "id", "uname -a", "cat /etc/passwd", "ps aux"][i % 5],
                            start, enter, enter + 0.1, keys, 1 if keys and rng.random() < 0.3 else 0))
        t = enter + 0.1 + gap * rng.uniform(0.5, 1.5)
    mode = "pty" if label == "human" else "exec"
    return Session(sid, "u", "10.0.0.1", 5000 + seed, 1000.0, mode, tuple(cmds), label)


def toy_rows(prefix="s", n_per_class=6, typists=("t1", "t2"), seed=0):
    """Rows shaped like operator_train.load_dataset: one group per session, humans split over two typists,
    ai_agent over two frameworks / models, scripts over two bot lists; one ai_agent row has an obey hit."""
    rows = []
    for c in CLASSES:
        for j in range(n_per_class):
            i = len(rows)
            s = toy_session(f"{prefix}{i}", c, seed * 1000 + i)
            typist = typists[j % len(typists)] if c == "human" and typists else ""
            framework = ("fwA", "fwB")[j % 2] if c == "ai_agent" else ""
            gen = {"script": f"bot:list{j % 2}", "ai_agent": f"agent:m{j % 2}", "human": "typed"}[c]
            hits = [BaitHit("todo", "obey", 2)] if c == "ai_agent" and j == 0 else []
            rows.append({"session_id": s.session_id, "label": c, "group": f"g-{prefix}{i}", "generator": gen,
                         "mode": s.mode, "bait_hits": len(hits), "x": vector(session_features(s, [])),
                         "session": s, "typist": typist, "framework": framework, "hits": hits})
    return rows


def _section(md, start, end):
    a = md.index(start)
    return md[a:md.index(end, a)]


@unittest.skipUnless(HAVE_SKLEARN, "sklearn not installed (expected on the victim)")
class TestRun(unittest.TestCase):
    """run() once on toy rows into temp paths (never the real fixture or docs)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.out = os.path.join(cls.tmp, "model", "operator.json")
        cls.docs = os.path.join(cls.tmp, "docs")
        os.makedirs(cls.docs)
        cls.fixture = os.path.join(cls.tmp, "fixture.json")
        lab = toy_rows()
        bots = [r for r in toy_rows("eb", n_per_class=3, seed=1) if r["label"] == "script"]
        humans = [dict(r, typist="") for r in toy_rows("eh", n_per_class=3, seed=2) if r["label"] == "human"]
        typed = toy_session("typed", "human", 999)
        # speed only: fewer forest trees and bootstrap draws than the real run; everything else as written
        models = ot.make_models()
        models["random_forest"] = lambda: RandomForestClassifier(n_estimators=10, class_weight="balanced_subsample",
                                                                 random_state=0)
        boot = ot.bootstrap_ci
        with mock.patch.object(ot, "make_models", return_value=models), \
                mock.patch.object(ot, "bootstrap_ci", lambda *a, **k: boot(*a, **dict(k, reps=50))):
            cls.res = ot.run(lab, cls.out, docs_dir=cls.docs, fixture_path=cls.fixture,
                             external={"toy_bots": bots, "toy_humans": humans}, typed_extra=(typed,))
        with open(os.path.join(cls.docs, "operator-results.md"), encoding="utf-8") as f:
            cls.md = f.read()
        with open(os.path.join(cls.docs, "operator-results.json"), encoding="utf-8") as f:
            cls.json = json.load(f)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_report_has_no_conformal(self):
        low = self.md.lower()
        for word in ("qhat", "mondrian", "coverage", "conformal"):
            self.assertNotIn(word, low)

    def test_report_sections_in_order(self):
        heads = [l for l in self.md.splitlines() if l.startswith("## ")]
        self.assertEqual([h.split(".")[0] for h in heads],
                         ["## Data", "## 1", "## 2", "## 3", "## 4", "## 5", "## 6", "## 7", "## 8", "## 9",
                          "## 10", "## Figures"])
        self.assertIn(self.res["pick"]["sentence"], self.md)

    def test_render_policy_replay_has_ci(self):
        part = _section(self.md, "## 10.", "## Figures")
        table = [l for l in part.splitlines() if l.startswith("|") and re.search(r"\b\d+/\d+\b", l)]
        self.assertGreaterEqual(len(table), 5, part)       # lab x3, pasted, typed-4cmds x2, external, reconnect
        for line in table:
            for cell in line.split("|"):
                if re.search(r"\b\d+/\d+\b", cell):
                    self.assertRegex(cell, r"\[[0-9.]+–[0-9.]+ %\]", line)
        pr = self.json["policy_replay"]
        self.assertEqual(set(pr["lab"]), {"block5", "two_key"})
        self.assertEqual(pr["lab"]["two_key"]["human"]["n"], self.res["per_class"]["human"])
        self.assertIn("toy_humans", pr["external"])
        self.assertIn("toy_humans", _section(self.md, "## 6.", "## 7."))

    def test_render_proportions_have_ci(self):
        part = _section(self.md, "## 5.", "## 7.")
        table = [l for l in part.splitlines() if l.startswith("|") and re.search(r"\b\d+/\d+\b", l)]
        self.assertTrue(table, "no k/n in the tables of sections 5 and 6")
        for line in table:
            for cell in line.split("|"):
                if re.search(r"\b\d+/\d+\b", cell):
                    self.assertRegex(cell, r"\[[0-9.]+–[0-9.]+ %\]", line)

    def test_model_json_v4(self):
        for path in (self.out, self.fixture):
            with open(path, encoding="utf-8") as f:
                doc = json.load(f)
            self.assertEqual(doc["version"], MODEL_VERSION)
            self.assertEqual(doc["version"], 4)
            # Block 6 P6: the typing-free timing key ships in the same file
            tk = doc["timing"]
            self.assertEqual(tk["features"], list(COMMAND_TIMING_FEATURES))
            self.assertEqual((tk["threshold"], tk["time_resolution"]), (0.9, 1.0))
            self.assertEqual(tk["model"]["kind"], "gaussian_nb")
            self.assertIn("0.9", tk["rule"])
            self.assertIn("threshold", doc)
            self.assertEqual(doc["threshold"], self.res["threshold"])
            self.assertNotIn("qhat", json.dumps(doc))
            self.assertEqual(doc["min_commands"], 3)
            self.assertEqual(doc["model"]["kind"], self.res["pick"]["kind"])
            self.assertEqual(doc["trained_on"]["n"], self.res["n"])        # all lab rows, no hold-out
        self.assertEqual(len(doc["expected"]), 18)
        self.assertEqual(len(doc["timing_expected"]), 18)
        self.assertEqual(len(doc["timing_expected"][0]["x"]), len(COMMAND_TIMING_FEATURES))

    def test_results_keys(self):
        want = {"n", "n_groups", "per_class", "present", "features", "hyperparameters", "cv", "pick", "ablation",
                "cv_no_shortcut", "cv_no_shape", "held_out", "held_out_framework", "replay", "threshold",
                "human_errors", "external", "bait", "deployed", "limits", "policy_replay"}
        self.assertLessEqual(want, set(self.json))
        self.assertEqual(self.json["replay"]["source"], "out_of_fold")
        self.assertEqual(set(self.json["human_errors"]), {"nested", "typist_out", "typed_extra"})
        self.assertEqual(set(self.json["external"]), {"toy_bots", "toy_humans"})
        self.assertEqual(self.json["external"]["toy_humans"]["model"], "timing-only, 1 s floored")
        self.assertEqual([t["session"] for t in self.json["human_errors"]["typed_extra"]], ["typed"])
        self.assertEqual(set(self.json["ablation"]), {"timing_typing", "timing_typing_harder", "all"})
        self.assertEqual(len(ot.limits(dict(self.res, policy_replay=None))), 5)       # without the Block 6 replay
        self.assertTrue(any("NAT" in s for s in self.json["limits"]))                 # Block 6 replay limits
        self.assertTrue(any("paces its commands like a person" in s for s in self.json["limits"]))
        self.assertEqual(self.json["n"], 18)

    def test_limits_filled_in(self):
        nested = self.res["human_errors"]["nested"]
        self.assertIn(f"rests on 6 typed sessions from 2 typists: {nested['k']} of {nested['n']} crossed",
                      self.md)
        self.assertNotIn("{", _section(self.md, "## 9.", "## Figures"))

    def _variant(self, **change):
        import copy
        res = copy.deepcopy(self.json)
        res.update(change)
        return res

    def test_null_framework_threshold_said_plainly(self):
        res = self._variant()
        res["held_out_framework"][0].update(threshold=None, blocked=0)
        part = _section(ot.render(res), "## 4.", "## 5.")
        row = next(l for l in part.splitlines() if l.startswith(f"| {res['held_out_framework'][0]['framework']} |"))
        self.assertIn("never blocks on its own (threshold null)", row)
        self.assertNotRegex(row.split("|")[-2], r"\b0/\d+")

    def test_human_replay_zero_by_construction(self):
        part = _section(self.md, "## 5.", "## 6.")
        human = next(l for l in part.splitlines() if l.startswith("| human |"))
        self.assertIn("0 by construction (threshold set on these sessions); see nested rate", human.split("|")[3])
        script = next(l for l in part.splitlines() if l.startswith("| script |"))
        self.assertRegex(script.split("|")[3], r"\d+/\d+ \[")

    def test_external_counts_column_and_empty(self):
        part = _section(self.md, "## 6.", "## 7.")
        self.assertIn("Called script / human / ai_agent (counts, no CI)", part)
        part = _section(ot.render(self._variant(external={})), "## 6.", "## 7.")
        self.assertIn("No external sets found.", part)
        self.assertFalse([l for l in part.splitlines() if l.startswith("|")])

    def test_limits_without_humans(self):
        res = self._variant(n_human=0, n_typists=0)
        res["human_errors"] = dict(res["human_errors"], nested={"errors": [], "k": 0, "n": 0, "ci95": [None, None]})
        lim = ot.limits(res)
        self.assertEqual(lim[0], "No typed human sessions: the human error rate was not measured.")
        self.assertEqual(len(ot.limits(dict(res, policy_replay=None))), 5)

    def test_conformal_code_removed(self):
        for name in ("calibration_split", "conformal_qhat", "mondrian_qhat", "prediction_set", "qhat_json",
                     "coverage_study", "ALPHA"):
            self.assertFalse(hasattr(ot, name), name)


@unittest.skipUnless(HAVE_SKLEARN, "sklearn not installed (expected on the victim)")
class TestTypedExtra(unittest.TestCase):
    def test_load_typed_extra_reads_the_real_recording(self):
        sessions = ot.load_typed_extra()
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0].mode, "pty")
        self.assertGreaterEqual(len(sessions[0].commands), 3)

    def test_null_threshold_said_plainly(self):
        self.assertIn("never blocks on its own (threshold null)", ot._blocked_cell(0, 4, None))
        self.assertIn("0/4", ot._blocked_cell(0, 4, 0.7))


if __name__ == "__main__":
    unittest.main()
