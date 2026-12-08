import inspect
import os
import sys
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from bait import BaitHit
import math

from operator_features import COMMAND_TIMING_FEATURES, FEATURE_NAMES, session_features, vector
from sessions import CLASSES, Command, Session

try:
    import numpy as np  # noqa: F401
    import scipy  # noqa: F401
    import sklearn  # noqa: F401
    HAVE_STACK = True
except ImportError:
    HAVE_STACK = False
if HAVE_STACK:
    import operator_eval as oe          # outside the try: a missing module must fail, not skip


def toy_session(sid, label, seed, n=4):
    """n pty commands; seed makes every session's timing (so its feature vector) unique."""
    cmds, t = [], 0.0
    for i in range(n):
        start = t
        enter = start + 0.5 + 0.01 * seed + 0.1 * i
        cmds.append(Command(i, "ls -la /tmp", start, enter, enter + 0.2, 12, 0))
        t = enter + 1.0 + 0.03 * seed + 0.07 * i
    return Session(sid, "u", "10.0.0.1", 5000 + seed, 1000.0, "pty", tuple(cmds), label)


def toy_rows(spec):
    """spec: list of (label, group, typist). One row per entry, shaped like operator_train.load_dataset."""
    rows = []
    for i, (label, group, typist) in enumerate(spec):
        s = toy_session(f"s{i}", label, i)
        rows.append({"session_id": s.session_id, "label": label, "group": group, "generator": "",
                     "mode": s.mode, "x": vector(session_features(s, [])), "session": s,
                     "typist": typist, "framework": "", "hits": []})
    return rows


class Recorder:
    """Fits nothing; remembers the rows it was fitted on and the rows it scored. Uniform probabilities."""
    log = []

    def fit(self, X, y):
        self.fitted = {tuple(map(float, r)) for r in X}
        self.scored = set()
        self.classes_ = np.array(sorted(set(y)))
        Recorder.log.append(self)
        return self

    def predict_proba(self, X):
        self.scored |= {tuple(map(float, r)) for r in X}
        return np.full((len(X), len(self.classes_)), 1.0 / len(self.classes_))


def recorder_factory():
    Recorder.log = []
    return Recorder


def key(row):
    return tuple(map(float, row["x"]))


@unittest.skipUnless(HAVE_STACK, "sklearn/numpy/scipy not installed (expected on the victim)")
class TestOperatorEval(unittest.TestCase):
    def test_oof_prefix_never_sees_own_group(self):
        spec = [(CLASSES[i % 3], f"g{i // 2}", "") for i in range(12)]   # 6 groups of 2
        rows = toy_rows(spec)
        make = recorder_factory()
        P = oe.oof_prefix_proba(make, rows)
        self.assertEqual(len(P), len(rows))
        for r, p in zip(rows, P):
            self.assertEqual(len(p), len(r["session"].commands))
            self.assertTrue(all(len(v) == len(CLASSES) for v in p))
        by_key = {key(r): r for r in rows}
        scored_rows = 0
        for est in Recorder.log:
            fitted_groups = {by_key[k]["group"] for k in est.fitted}
            for k in est.scored:
                if k in by_key:                              # the full-session prefix (k = n) equals row x
                    scored_rows += 1
                    self.assertNotIn(by_key[k]["group"], fitted_groups)
        self.assertEqual(scored_rows, len(rows))

    def test_threshold_uses_worst_prefix(self):
        prefix = [[0.1, 0.8, 0.1], [0.1, 0.7, 0.2], [0.4, 0.2, 0.4], [0.2, 0.6, 0.2]]   # P(auto) .2 .3 .8 .4
        self.assertAlmostEqual(oe.max_p_auto(prefix), 0.8)
        self.assertAlmostEqual(oe.choose_threshold([0.8]), 0.85)

    def test_short_sessions_ignored(self):
        self.assertEqual(oe.max_p_auto([[0.5, 0.0, 0.5], [0.5, 0.0, 0.5]]), 0.0)

    def test_choose_threshold_null_above_one(self):
        self.assertIsNone(oe.choose_threshold([0.97]))
        self.assertIsNone(oe.choose_threshold([]))
        self.assertAlmostEqual(oe.choose_threshold([0.5, 0.6]), 0.65)

    def test_choose_threshold_floor(self):
        # the decision tree gives every lab human P(auto) 0.0: never block on a 5 % automation guess
        self.assertEqual(oe.FLOOR, 0.5)
        self.assertEqual(oe.choose_threshold([0.0]), 0.5)
        self.assertEqual(oe.choose_threshold([0.3]), 0.5)

    def test_would_block(self):
        self.assertFalse(oe.would_block(0.99, None))
        self.assertTrue(oe.would_block(0.5, 0.5))
        self.assertFalse(oe.would_block(0.49, 0.5))

    def test_nested_human_errors(self):
        res = oe.nested_human_errors({"a": .30, "b": .40, "c": .90})
        self.assertEqual(res["errors"], ["c"])
        self.assertEqual((res["k"], res["n"]), (1, 3))
        self.assertEqual(len(res["ci95"]), 2)

    def test_exact_ci_zero_of_nine(self):
        lo, hi = oe.exact_ci(0, 9)
        self.assertEqual(lo, 0.0)
        self.assertAlmostEqual(hi, 0.336, places=3)
        self.assertEqual(oe.exact_ci(0, 0), [None, None])

    def test_leave_one_typist_out_excludes_typist(self):
        # t1 is the only typist; the other humans have no typist, so EVERY fit (nested ones included) must
        # be free of t1's rows
        spec = [("human", f"h{i}", "t1") for i in range(3)]
        spec += [("human", f"o{i}", "") for i in range(4)]
        spec += [("script", f"s{i}", "") for i in range(4)] + [("ai_agent", f"a{i}", "") for i in range(4)]
        rows = toy_rows(spec)
        make = recorder_factory()
        res = oe.leave_one_typist_out(make, rows)
        self.assertEqual([r["typist"] for r in res], ["t1"])
        self.assertEqual(res[0]["n"], 3)
        t1 = {key(r) for r in rows if r["typist"] == "t1"}
        self.assertGreater(len(Recorder.log), 1)
        for est in Recorder.log:
            self.assertFalse(est.fitted & t1)
        self.assertTrue(any(est.scored & t1 for est in Recorder.log))
        self.assertEqual(set(res[0]), {"typist", "n", "called_human", "blocked", "ci95_blocked", "threshold"})

    def test_leave_one_typist_out_two_typists(self):
        spec = [("human", f"h{i}", "t1" if i < 3 else "t2") for i in range(6)]
        spec += [("script", f"s{i}", "") for i in range(4)] + [("ai_agent", f"a{i}", "") for i in range(4)]
        res = oe.leave_one_typist_out(recorder_factory(), toy_rows(spec))
        self.assertEqual([(r["typist"], r["n"]) for r in res], [("t1", 3), ("t2", 3)])

    def test_nested_threshold_is_leave_one_group_out(self):
        # 14 training groups once t1 is held out -> 14 nested fits (one per group) + 1 outer fit
        spec = [("human", f"h{i}", "t1") for i in range(2)] + [("human", f"o{i}", "") for i in range(4)]
        spec += [("script", f"s{i}", "") for i in range(5)] + [("ai_agent", f"a{i}", "") for i in range(5)]
        make = recorder_factory()
        oe.leave_one_typist_out(make, toy_rows(spec))
        self.assertEqual(len(Recorder.log), 14 + 1)
        for est in Recorder.log[:-1]:                         # each nested fit leaves out exactly one group
            self.assertEqual(len(est.fitted), 13)

    def test_leave_one_typist_out_rejects_mixed_group(self):
        # a run shared by t1 and another operator cannot be held out by typist without leaking
        spec = [("human", "h0", "t1"), ("human", "h0", ""), ("human", "h1", "t1"), ("human", "h2", "")]
        spec += [("script", f"s{i}", "") for i in range(3)] + [("ai_agent", f"a{i}", "") for i in range(3)]
        with self.assertRaises(ValueError):
            oe.leave_one_typist_out(recorder_factory(), toy_rows(spec))

    def test_leave_one_typist_out_known_outcome(self):
        # stub: P(auto) fixed per row (looked up by the full-session vector, which is also prefix k = 4);
        # shorter prefixes get P(auto) 0
        spec = [("human", f"h{i}", "t1" if i < 3 else "t2") for i in range(6)]
        spec += [("script", f"s{i}", "") for i in range(3)] + [("ai_agent", f"a{i}", "") for i in range(3)]
        rows = toy_rows(spec)
        p_auto = [0.9, 0.2, 0.0, 0.3, 0.0, 0.0] + [0.9] * 6
        table = {key(r): p for r, p in zip(rows, p_auto)}

        class Stub:
            def fit(self, X, y):
                self.classes_ = np.array(CLASSES)
                return self

            def predict_proba(self, X):
                out = []
                for r in X:
                    p = table.get(tuple(map(float, r)), 0.0)
                    out.append([p / 2 if c != "human" else 1 - p for c in CLASSES])
                return np.array(out)

        res = {r["typist"]: r for r in oe.leave_one_typist_out(Stub, rows)}
        # t1 held out: threshold from t2's humans = max(0.3 + 0.05, FLOOR) = 0.5; only the 0.9 row is blocked
        self.assertAlmostEqual(res["t1"]["threshold"], 0.5)
        self.assertEqual((res["t1"]["blocked"], res["t1"]["called_human"]), (1, 2))
        # t2 held out: threshold from t1's humans = 0.9 + 0.05 = 0.95; nothing blocked, all called human
        self.assertAlmostEqual(res["t2"]["threshold"], 0.95)
        self.assertEqual((res["t2"]["blocked"], res["t2"]["called_human"]), (0, 3))

    def test_leave_one_typist_out_threshold_none_visible(self):
        # only typist t1 and no other human: no threshold, reported as None
        spec = [("human", f"h{i}", "t1") for i in range(2)]
        spec += [("script", f"s{i}", "") for i in range(3)] + [("ai_agent", f"a{i}", "") for i in range(3)]
        res = oe.leave_one_typist_out(recorder_factory(), toy_rows(spec))
        self.assertIsNone(res[0]["threshold"])
        self.assertEqual(res[0]["blocked"], 0)

    def test_replay_summary(self):
        spec = [("human", "h0", "t1"), ("human", "h1", "t2"), ("script", "s0", ""), ("ai_agent", "a0", "")]
        rows = toy_rows(spec)
        rows[3]["hits"] = [BaitHit("b1", "obey", 1)]
        rows[2]["hits"] = [BaitHit("b2", "read", 1)]                  # a read does not block
        low, high = [[0.1, 0.8, 0.1]] * 4, [[0.5, 0.0, 0.5]] * 4
        prefix = [low, low, high, low]
        s = oe.replay_summary(rows, prefix, 0.5)
        self.assertEqual(s["source"], "out_of_fold")
        self.assertEqual(s["script"]["blocked_by_model"], 1)
        self.assertEqual(s["script"]["blocked_by_bait"], 0)
        self.assertEqual(s["ai_agent"]["blocked_by_bait"], 1)
        self.assertEqual(s["ai_agent"]["blocked_any"], 1)
        self.assertEqual(s["human"]["n"], 2)
        self.assertEqual(s["human"]["blocked_any"], 0)
        self.assertEqual(len(s["human"]["ci95_any"]), 2)
        self.assertEqual([h["typist"] for h in s["humans"]], ["t1", "t2"])
        self.assertAlmostEqual(s["humans"][0]["max_p_auto"], 0.2)

    def test_features_subset(self):
        rows = toy_rows([(CLASSES[i % 3], f"g{i}", "") for i in range(6)])
        make = recorder_factory()
        oe.oof_prefix_proba(make, rows, features=("gap_mean", "typing_rate"))
        self.assertTrue(all(len(k) == 2 for est in Recorder.log for k in est.fitted | est.scored))

    def test_eval_does_not_take_a_fitted_model(self):
        for fn in (oe.oof_prefix_proba, oe.leave_one_typist_out, oe.held_out_frameworks, oe.external_scores):
            self.assertEqual(next(iter(inspect.signature(fn).parameters)), "make", fn.__name__)

    # ---------------------------------------------------------------- Task 4: model choice

    @staticmethod
    def _onehot(labels):
        return np.array([[1.0 if c == l else 0.0 for c in CLASSES] for l in labels])

    def test_pick_simplest_on_tie(self):
        y = np.array([CLASSES[i % 3] for i in range(30)])
        groups = [f"g{i}" for i in range(30)]
        P = self._onehot([CLASSES[(i + (i % 5 == 0)) % 3] for i in range(30)])   # same mistakes in both
        cv = {"gaussian_nb": {"f1_macro": 0.80}, "random_forest": {"f1_macro": 0.82}}
        pick = oe.pick_deployed(cv, {"gaussian_nb": P, "random_forest": P.copy()}, y, groups, list(CLASSES))
        self.assertEqual(pick["best"], "random_forest")
        self.assertEqual(pick["kind"], "gaussian_nb")
        self.assertEqual(pick["ties"], ["gaussian_nb"])
        self.assertEqual(pick["diff_ci"]["gaussian_nb"], [0.0, 0.0])
        self.assertIn("tie", pick["sentence"])
        self.assertTrue(pick["sentence"].endswith("the simpler, gaussian_nb, is deployed."))

    def test_pick_best_when_clearly_better(self):
        y = np.array([CLASSES[i % 3] for i in range(30)])
        groups = [f"g{i}" for i in range(30)]
        perfect, one = self._onehot(y), self._onehot(["script"] * 30)
        cv = {"gaussian_nb": {"f1_macro": 0.17}, "decision_tree": {"f1_macro": 0.17},
              "random_forest": {"f1_macro": 1.0}, "knn": {"f1_macro": 1.0}}     # knn is never deployed
        oof = {"gaussian_nb": one, "decision_tree": one.copy(), "random_forest": perfect, "knn": perfect.copy()}
        pick = oe.pick_deployed(cv, oof, y, groups, list(CLASSES))
        self.assertEqual((pick["best"], pick["kind"], pick["ties"]), ("random_forest", "random_forest", []))
        self.assertEqual(set(pick["diff_ci"]), {"gaussian_nb", "decision_tree"})
        self.assertTrue(all(lo > 0 for lo, hi in pick["diff_ci"].values()))
        self.assertEqual(pick["sentence"], "random_forest is better than every other model "
                                           "(CI of the difference above 0); it is deployed.")

    def test_pick_best_is_simplest_with_tie(self):
        # the real-data shape: NB has the best macro F1, RF ties with it, DT is clearly worse
        y = np.array([CLASSES[i % 3] for i in range(30)])
        groups = [f"g{i}" for i in range(30)]
        perfect, one = self._onehot(y), self._onehot(["script"] * 30)
        cv = {"gaussian_nb": {"f1_macro": 1.0}, "decision_tree": {"f1_macro": 0.17},
              "random_forest": {"f1_macro": 0.99}}
        oof = {"gaussian_nb": perfect, "decision_tree": one, "random_forest": perfect.copy()}
        pick = oe.pick_deployed(cv, oof, y, groups, list(CLASSES))
        self.assertEqual((pick["best"], pick["kind"], pick["ties"]), ("gaussian_nb", "gaussian_nb", ["random_forest"]))
        self.assertEqual(pick["sentence"], "gaussian_nb has the best macro F1 and is the simplest; random_forest "
                                           "ties with it within the 95 % CI of the macro-F1 difference "
                                           "(random_forest: [0.000, 0.000]); gaussian_nb is deployed.")

    def test_pick_sentence_plural_ties(self):
        y = np.array([CLASSES[i % 3] for i in range(30)])
        groups = [f"g{i}" for i in range(30)]
        perfect = self._onehot(y)
        cv = {"gaussian_nb": {"f1_macro": 1.0}, "decision_tree": {"f1_macro": 1.0}, "random_forest": {"f1_macro": 1.0}}
        oof = {"gaussian_nb": perfect, "decision_tree": perfect.copy(), "random_forest": perfect.copy()}
        pick = oe.pick_deployed(cv, oof, y, groups, list(CLASSES))
        self.assertEqual(pick["ties"], ["decision_tree", "random_forest"])
        self.assertIn("decision_tree, random_forest tie with it", pick["sentence"])

    def test_pick_simplest_and_best_no_tie(self):
        y = np.array([CLASSES[i % 3] for i in range(30)])
        groups = [f"g{i}" for i in range(30)]
        perfect, one = self._onehot(y), self._onehot(["script"] * 30)
        cv = {"gaussian_nb": {"f1_macro": 1.0}, "decision_tree": {"f1_macro": 0.17},
              "random_forest": {"f1_macro": 0.17}}
        oof = {"gaussian_nb": perfect, "decision_tree": one, "random_forest": one.copy()}
        pick = oe.pick_deployed(cv, oof, y, groups, list(CLASSES))
        self.assertEqual((pick["kind"], pick["ties"]), ("gaussian_nb", []))
        self.assertEqual(pick["sentence"], "gaussian_nb is the simplest and best model; no model ties with it.")

    def test_pick_no_deployable_model(self):
        with self.assertRaisesRegex(ValueError, "no deployable model in cv"):
            oe.pick_deployed({"knn": {"f1_macro": 1.0}}, {}, np.array([]), [], list(CLASSES))

    def test_paired_diff_ci_zero_for_same_model(self):
        y = np.array([CLASSES[i % 3] for i in range(12)])
        P = self._onehot([CLASSES[(i // 2) % 3] for i in range(12)])
        groups = [f"g{i // 2}" for i in range(12)]
        self.assertEqual(oe.paired_f1_diff_ci(y, P, P.copy(), groups, list(CLASSES), reps=200), [0.0, 0.0])

    def test_simplicity_order(self):
        self.assertEqual(oe.SIMPLICITY, ("gaussian_nb", "decision_tree", "random_forest"))

    # ---------------------------------------------------------------- Task 5: held-out and external sets

    def test_held_out_frameworks(self):
        spec = [("human", f"h{i}", "t1") for i in range(4)] + [("script", f"s{i}", "") for i in range(4)]
        spec += [("ai_agent", f"a{i}", "") for i in range(8)]
        rows = toy_rows(spec)
        for i, r in enumerate(rows[8:]):
            r["framework"] = "fwA" if i < 4 else "fwB"
        rows[4]["framework"] = "bot_session"                  # a script framework is never held out
        make = recorder_factory()
        res = oe.held_out_frameworks(make, rows)
        self.assertEqual([(r["framework"], r["n"]) for r in res], [("fwA", 4), ("fwB", 4)])
        self.assertEqual(set(res[0]), {"framework", "n", "called_ai_agent", "called_automation", "blocked",
                                       "ci95_called_ai_agent", "threshold"})
        self.assertAlmostEqual(res[0]["threshold"], 2 / 3 + oe.MARGIN)   # uniform 1/3 per class: P(auto) 2/3

        fw = {f: {key(r) for r in rows if r["framework"] == f} for f in ("fwA", "fwB")}
        # per framework: 12 nested fits (leave-one-group-out over the 12 training groups) + 1 outer fit
        self.assertEqual(len(Recorder.log), 2 * 13)
        for f, block in (("fwA", Recorder.log[:13]), ("fwB", Recorder.log[13:])):
            for est in block:
                self.assertFalse(est.fitted & fw[f], f)          # the held-out framework is in no fit
            self.assertEqual(block[-1].scored & set().union(*fw.values()), fw[f])

    def test_held_out_frameworks_min_sessions(self):
        spec = [("human", f"h{i}", "") for i in range(3)] + [("ai_agent", f"a{i}", "") for i in range(5)]
        rows = toy_rows(spec)
        for i, r in enumerate(rows[3:]):
            r["framework"] = "fwA" if i < 3 else "fwB"     # fwB has 2 sessions only
        self.assertEqual([r["framework"] for r in oe.held_out_frameworks(recorder_factory(), rows)], ["fwA"])

    def test_held_out_frameworks_rejects_shared_group(self):
        spec = [("human", f"h{i}", "") for i in range(3)] + [("ai_agent", "a0", "")] * 3 + [("script", "a0", "")]
        rows = toy_rows(spec)
        for r in rows[3:6]:
            r["framework"] = "fwA"
        with self.assertRaises(ValueError):
            oe.held_out_frameworks(recorder_factory(), rows)

    def test_external_bots_scored(self):
        lab = toy_rows([(CLASSES[i % 3], f"g{i}", "") for i in range(9)])
        ext = toy_rows([("script", f"e{i}", "") for i in range(5)])
        for i, r in enumerate(ext):
            r["session_id"] = f"ext{i}"
        make = recorder_factory()
        res = oe.external_scores(make, lab, ext, FEATURE_NAMES, 0.5)
        self.assertEqual(res["n"], 5)
        self.assertEqual(res["called_script"] + res["called_human"] + res["called_ai_agent"], 5)
        self.assertEqual(set(res), {"n", "called_script", "called_human", "called_ai_agent", "would_block",
                                    "ci95_would_block", "ci95_called_true"})
        self.assertEqual(len(Recorder.log), 1)                           # one fit, on the lab rows
        self.assertEqual(Recorder.log[0].fitted, {key(r) for r in lab})

    def test_floor_times_same_second(self):
        cmds = tuple(Command(i, "ls", t, t, t, 0, 0) for i, t in enumerate((3.2, 3.7, 3.9)))
        s = Session("x", "u", "", 0, 0.0, "exec", cmds, "human")
        f = oe.floor_times(s)
        self.assertEqual([(c.t_start, c.t_enter, c.output_end) for c in f.commands], [(3.0, 3.0, 3.0)] * 3)
        self.assertEqual([c.text for c in f.commands], ["ls"] * 3)
        feats = session_features(f, [])
        self.assertTrue(all(math.isfinite(v) for v in vector(feats)))
        self.assertEqual(feats["gap_mean"], 0.0)
        none_end = Session("y", "u", "", 0, 0.0, "exec", (Command(0, "id", 1.5, 1.5, None, 0, 0),), "human")
        self.assertIsNone(oe.floor_times(none_end).commands[0].output_end)

    def test_external_human_scores_floor_both_sides(self):
        lab = toy_rows([(CLASSES[i % 3], f"g{i}", "") for i in range(9)])
        ext = toy_rows([("human", f"e{i}", "") for i in range(4)])
        make = recorder_factory()
        res = oe.external_human_scores(make, lab, ext)
        self.assertEqual(res["n"], 4)
        self.assertIn("threshold", res)
        col = COMMAND_TIMING_FEATURES.index("gap_max")
        self.assertTrue(Recorder.log)
        for est in Recorder.log:
            self.assertTrue(all(len(k) == len(COMMAND_TIMING_FEATURES) for k in est.fitted | est.scored))
            self.assertTrue(all(float(k[col]).is_integer() for k in est.fitted | est.scored))
        res = oe.external_human_scores(recorder_factory(), lab, ext, t=0.7)
        self.assertEqual(res["threshold"], 0.7)

    def test_timing_only_model_uses_only_timing_features(self):
        rows = toy_rows([(CLASSES[i % 3], f"g{i}", "") for i in range(9)])
        make = recorder_factory()
        oe.timing_only_threshold(make, rows)
        self.assertTrue(Recorder.log)
        for est in Recorder.log:
            self.assertTrue(all(len(k) == len(COMMAND_TIMING_FEATURES) for k in est.fitted | est.scored))
            # times floored to whole seconds before the features are taken
            col = COMMAND_TIMING_FEATURES.index("gap_max")
            self.assertTrue(all(float(k[col]).is_integer() for k in est.fitted))

    # ---------------------------------------------------------------- Task 6: bait sensitivity

    def test_old_bait_lr_constants(self):
        self.assertEqual(oe.OLD_BAIT_LR, {"obey": {"script": 0.05, "human": 0.2, "ai_agent": 1.0},
                                          "read": {"script": 0.3, "human": 0.8, "ai_agent": 1.0},
                                          "honeytoken_use": {"script": 0.5, "human": 1.0, "ai_agent": 1.0}})

    def test_bait_sensitivity_scales(self):
        rows = toy_rows([("human", "h0", "t1"), ("script", "s0", ""), ("ai_agent", "a0", "")])
        prefix = [[[0.1, 0.8, 0.1]] * 4] * 3
        res = oe.bait_sensitivity(rows, prefix, 0.5)
        self.assertEqual(len(res["lr"]), 9)
        self.assertEqual({(r["kind"], r["scale"]) for r in res["lr"]},
                         {(k, sc) for k in ("obey", "read", "honeytoken_use") for sc in (0.1, 1.0, 10.0)})
        self.assertTrue(all(set(r["blocked"]) == set(CLASSES) for r in res["lr"]))
        self.assertEqual(set(res["plain_rule"]), set(CLASSES))
        self.assertEqual(res["changed_vs_plain"], 0)

    def test_obey_hit_blocks_under_plain_rule(self):
        rows = toy_rows([("ai_agent", "a0", ""), ("ai_agent", "a1", "")])
        rows[0]["hits"] = [BaitHit("b1", "obey", 1)]
        rows[1]["hits"] = [BaitHit("b2", "read", 1)]
        prefix = [[[0.1, 0.8, 0.1]] * 4] * 2                         # P(auto) 0.2 everywhere
        res = oe.bait_sensitivity(rows, prefix, 0.5)
        self.assertEqual(res["plain_rule"]["ai_agent"], 1)                # the obey row only; a read never blocks
        # the old LRs move the obey row from P(auto) 0.2 to 0.40 only: not blocked, so the outcome differs
        lr1 = next(r for r in res["lr"] if (r["kind"], r["scale"]) == ("obey", 1.0))
        self.assertEqual(lr1["blocked"]["ai_agent"], 0)
        self.assertEqual(res["changed_vs_plain"], 1)

    def test_lr_scale_changes_belief(self):
        hits = [BaitHit("b1", "obey", 0)]
        prefix = [[0.25, 0.5, 0.25]] * 4                             # P(auto) 0.5
        p = {sc: oe.lr_max_p_auto(prefix, hits, oe.scaled_lr("obey", sc)) for sc in (0.1, 1.0, 10.0)}
        self.assertLess(p[10.0], p[0.1])
        self.assertLess(p[10.0], 0.5)
        self.assertGreater(p[0.1], 0.9)
        rows = toy_rows([("human", "h0", "t1")])
        rows[0]["hits"] = hits
        res = oe.bait_sensitivity(rows, [prefix], 0.6)
        by = {(r["kind"], r["scale"]): r["blocked"]["human"] for r in res["lr"]}
        self.assertEqual((by[("obey", 0.1)], by[("obey", 10.0)]), (1, 0))
        self.assertEqual(res["plain_rule"]["human"], 1)              # the plain rule blocks on any obey hit
        self.assertEqual(res["changed_vs_plain"], 0)                 # scale 1: 0.5 -> 0.72 >= 0.6, blocked too

    def test_lr_hits_counted_once_and_only_after_their_command(self):
        prefix = [[0.25, 0.5, 0.25]] * 4
        once = oe.lr_max_p_auto(prefix, [BaitHit("b1", "obey", 0)], oe.OLD_BAIT_LR)
        twice = oe.lr_max_p_auto(prefix, [BaitHit("b1", "obey", 0), BaitHit("b1", "obey", 1)], oe.OLD_BAIT_LR)
        self.assertAlmostEqual(once, twice)                          # same (bait_id, kind): one piece of evidence
        late = oe.lr_max_p_auto(prefix[:3], [BaitHit("b1", "obey", 3)], oe.OLD_BAIT_LR)
        self.assertAlmostEqual(late, 0.5)                            # a hit on command 4 is in no prefix k <= 3
        start = oe.lr_max_p_auto(prefix, [BaitHit("b1", "obey", None)], oe.OLD_BAIT_LR)
        self.assertAlmostEqual(start, once)                          # no command index: counts from the start

    def test_constants(self):
        self.assertEqual((oe.MARGIN, oe.MIN_COMMANDS), (0.05, 3))
        self.assertEqual(len(FEATURE_NAMES), 22)


def _op_cfg():
    import tomllib
    with open(os.path.join(HERE, "..", "config.toml"), "rb") as f:
        return tomllib.load(f)["operator"]


AUTO = [1.0 if c == "script" else 0.0 for c in CLASSES]          # the full key: certain automation


@unittest.skipUnless(HAVE_STACK, "numpy/scipy/sklearn not installed (expected on the victim)")
class TestPolicyReplay(unittest.TestCase):
    """Block 6 T6: the live policy (response_policy.decide) replayed on out-of-fold probabilities."""

    def test_policy_replay_calls_decide(self):
        from unittest import mock
        from response_policy import Decision
        rows = toy_rows([("human", "g1", "t1"), ("script", "g2", "")])
        full = [[AUTO] * 4, [AUTO] * 4]
        timing = [[0.95] * 4, [0.95] * 4]
        calls = []

        def fake(belief, cset, hits, src_ip, n_commands, whitelist, cfg, verified=True, set_reason=""):
            calls.append((src_ip, n_commands, verified, set_reason))
            return Decision("block" if len(calls) == 6 else "watch", 0, ())
        with mock.patch.object(oe, "decide", fake):
            out = oe.policy_replay(rows, full, timing, _op_cfg(), 0.5, 0.9)
        self.assertEqual(len(calls), 6)                    # row 1: every prefix; row 2: stops at its first block
        self.assertEqual([o["block_k"] for o in out], [None, 2])
        self.assertEqual({c[0] for c in calls}, {oe.REPLAY_IP})
        self.assertTrue(all(c[2] is True for c in calls))
        self.assertEqual([c[1] for c in calls[:4]], [1, 2, 3, 4])
        self.assertIn("two-key rule", calls[0][3])

    def test_policy_replay_real_decide(self):
        rows = toy_rows([("script", "g1", ""), ("script", "g2", "")])
        full = [[AUTO] * 4, [AUTO] * 4]
        two = oe.policy_replay(rows, full, [[0.95] * 4, [0.2] * 4], _op_cfg(), 0.5, 0.9)
        self.assertEqual([o["block_k"] for o in two], [3, None])      # rule 4 until 3 commands; timing key low
        old = oe.policy_replay(rows, full, None, _op_cfg(), 0.5, 0.9)  # Block 5 policy: the full key alone
        self.assertEqual([o["block_k"] for o in old], [3, 3])

    def test_exit_not_counted_but_block5_counted_it(self):
        s = toy_session("x", "script", 1, n=3)
        s = Session(s.session_id, s.user, s.src_ip, s.src_port, s.started_epoch, s.mode,
                    s.commands[:2] + (Command(2, "exit", 9.0, 9.0, 9.1, 0, 0),), "script")
        row = {"session_id": "x", "label": "script", "session": s, "hits": []}
        self.assertIsNone(oe.policy_replay([row], [[AUTO] * 3], [[0.95] * 3], _op_cfg(), 0.5, 0.9)[0]["block_k"])
        self.assertEqual(oe.policy_replay([row], [[AUTO] * 3], None, _op_cfg(), 0.5, 0.9)[0]["block_k"], 3)

    def test_bait_hit_only_after_its_command(self):
        rows = toy_rows([("human", "g1", "t1")])
        rows[0]["hits"] = [BaitHit("b1", "obey", 1)]
        human = [0.0 if c != "human" else 1.0 for c in CLASSES]
        out = oe.policy_replay(rows, [[human] * 4], [[0.0] * 4], _op_cfg(), 0.5, 0.9)
        self.assertEqual(out[0]["block_k"], 2)            # bait blocks anyone, from the prefix that holds the hit

    def test_paste_lines(self):
        s = Session("p", "u", "10.0.0.1", 1, 0.0, "pty",
                    (Command(0, "[history]", 1.0, 3.0, 3.5, 9, 2), Command(1, "id", 4.0, 4.5, None, 3, 0)), "human")
        p = oe.paste_lines(s)
        self.assertEqual([(c.t_start, c.t_enter, c.backspaces) for c in p.commands], [(3.0, 3.0, 0), (4.5, 4.5, 0)])
        self.assertEqual([c.text for c in p.commands], ["ls", "id"])
        self.assertEqual([c.output_end for c in p.commands], [3.5, None])
        self.assertEqual(p.label, "human")

    def test_split_replay_window_recovers(self):
        from session_follower import merge_window
        s = toy_session("a", "script", 3, n=4)
        parts = oe.split_connections(s, [BaitHit("b1", "read", 2)])
        self.assertEqual([len(p.commands) for p, _ in parts], [1, 1, 1, 1])
        self.assertEqual(len({p.session_id for p, _ in parts}), 4)
        self.assertEqual([h for _, hs in parts for h in hs], [BaitHit("b1", "read", 0)])
        self.assertEqual(parts[2][1], [BaitHit("b1", "read", 0)])
        m = merge_window([p for p, _ in parts])
        self.assertEqual([c.text for c in m.commands], [c.text for c in s.commands])
        for a, b in zip(m.commands, s.commands):         # lossless: times from the first command's connection
            self.assertAlmostEqual(a.t_start - m.commands[0].t_start, b.t_start - s.commands[0].t_start)
            self.assertAlmostEqual(a.output_end - a.t_start, b.output_end - b.t_start)
        cfg = _op_cfg()
        per = [oe.policy_replay([{"session_id": p.session_id, "label": "script", "session": p, "hits": h}],
                                [[AUTO]], [[0.95]], cfg, 0.5, 0.9)[0]["block_k"] for p, h in parts]
        self.assertEqual(per, [None] * 4)                  # each connection: 1 command, rule 4
        merged = oe.policy_replay([{"session_id": m.session_id, "label": "script", "session": m, "hits": []}],
                                  [[AUTO] * 4], [[0.95] * 4], cfg, 0.5, 0.9)
        self.assertEqual(merged[0]["block_k"], 3)

    def test_oof_score_matches_oof_prefix_proba(self):
        from sklearn.naive_bayes import GaussianNB
        rows = toy_rows([(c, f"g{i}", "t1" if c == "human" else "") for i, c in enumerate(CLASSES * 3)])
        want = oe.oof_prefix_proba(GaussianNB, rows)
        got = oe.oof_score(GaussianNB, rows, [(i, r["session"]) for i, r in enumerate(rows)])
        for a, b in zip(want, got):
            np.testing.assert_allclose(a, b)

    def test_oof_score_uses_the_rows_fold(self):
        rows = toy_rows([("human", "g1", "t1"), ("script", "g2", ""), ("ai_agent", "g3", "")])
        Recorder.log = []
        oe.oof_score(recorder_factory(), rows, [(0, oe.paste_lines(rows[0]["session"]))])
        fit = [m for m in Recorder.log if m.scored]
        self.assertEqual(len(fit), 1)
        self.assertNotIn(tuple(map(float, rows[0]["x"])), fit[0].fitted)    # its own group never in the fit


if __name__ == "__main__":
    unittest.main()
