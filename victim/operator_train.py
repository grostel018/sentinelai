#!/usr/bin/env python3
"""
operator_train.py — train, evaluate and export the "who is at the keyboard" model, and write the report.

    python victim/operator_train.py                          # defaults below (desktop: needs sklearn, scipy)
    python victim/operator_train.py --sessions victim/logs/sessions --external victim/logs/external \
        --out victim/model/operator.json

One command does it all: the deployed model (format v4, with its block threshold and timing key) and docs/operator-results.md
+ .json + figures docs/figures/operator_*.png. Every number in the report is out of sample (operator_eval.py):
a session is only scored by a model fitted without its group.

Data: every labelled session in labels.csv -> operator_features.session_features with NO bait hits: the model
learns behaviour only; bait is a plain rule in response_policy (an obey or honeytoken-use hit blocks anyone).
Group = run_id from the ledger (one agent run can open several SSH sessions; a run is never split between train
and test), or the session id when a session has no run. External sets (logs/external/<set>/) are never trained on.

Report: 1 leave-one-group-out CV (DT, NB, KNN, RF, prior dummy; cluster-bootstrap CIs) and the deployed kind =
the simplest of NB / DT / RF tying with the best; 2 ablation; 3 shortcut check; 4 held-out generator / framework;
5 threshold from out-of-fold typed human sessions, replay, nested and leave-one-typist-out human errors, the real
typed-4cmds recording; 6 external sets; 7 bait rule vs old LRs; 8 deployed model (fitted on ALL lab rows); 9 limits.
"""

import argparse
import csv
import glob
import json
import math
import os
import random
import shutil
import sys
import tempfile

import numpy as np
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import LeaveOneGroupOut
from sklearn.naive_bayes import GaussianNB
from sklearn.neighbors import KNeighborsClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

import calibration
import model_card
from bait import load_catalog, session_hits
from label_sessions import CSV_NAME, framework_of, read_ledger
from operator_features import (COMMAND_TIMING_FEATURES, FEATURE_NAMES, HARDER_TO_FAKE_FEATURES, TIMING_TYPING_FEATURES,
                               session_features, vector)
from operator_model import proba_from_export
from sessions import CLASSES, load_fixture, load_recording

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DEFAULT_SESSIONS = os.path.join(HERE, "logs", "sessions")
DEFAULT_EXTERNAL = os.path.join(HERE, "logs", "external")
TYPED_REC = os.path.join(HERE, "tests", "data", "rec", "typed-4cmds")   # real typed session, never trained on
DEFAULT_OUT = os.path.join(HERE, "model", "operator.json")
DEFAULT_LEDGERS = os.path.join(REPO, "attacker", "ledger*.jsonl")
DOCS = os.path.join(REPO, "docs")
FIXTURE = os.path.join(HERE, "tests", "data", "operator_model_fixture.json")
CONFIG = os.path.join(HERE, "config.toml")             # [operator] policy and costs, for the live policy replay
SHORTCUT_FEATURES = ("exec_mode", "has_typing")
# Wider check: everything that describes the session's shape rather than the operator's behaviour
# (a class collected in only one mode, e.g. all exec, could be recognised by these alone).
SHAPE_FEATURES = SHORTCUT_FEATURES + ("typing_rate", "backspace_rate", "n_commands", "has_reply_timing",
                                      "reply_gap_median")
ABLATION = {"timing_typing": TIMING_TYPING_FEATURES,
            "timing_typing_harder": TIMING_TYPING_FEATURES + HARDER_TO_FAKE_FEATURES,
            "all": FEATURE_NAMES}
SEED = 0


def make_models():
    """name -> factory. Hyperparameters are reported as they are written here."""
    return {
        "decision_tree": lambda: DecisionTreeClassifier(class_weight="balanced", min_samples_leaf=2,
                                                        random_state=SEED),
        "gaussian_nb": lambda: GaussianNB(),
        "knn": lambda: make_pipeline(StandardScaler(), KNeighborsClassifier(n_neighbors=5)),
        "random_forest": lambda: RandomForestClassifier(n_estimators=200, class_weight="balanced_subsample",
                                                        min_samples_leaf=1, random_state=SEED, n_jobs=-1),
        "dummy_prior": lambda: DummyClassifier(strategy="prior"),
    }


HYPERPARAMS = {
    "decision_tree": "class_weight=balanced, min_samples_leaf=2, no depth limit",
    "gaussian_nb": "var_smoothing=1e-9 (default)",
    "knn": "StandardScaler + k=5, uniform weights, Euclidean",
    "random_forest": "200 trees, class_weight=balanced_subsample, min_samples_leaf=1, max_features=sqrt",
    "dummy_prior": "always predicts the training class frequencies",
}


# ---------------------------------------------------------------- data

def group_of(row):
    return row.get("run_id") or row["session_id"]


def generator_family(tool):
    """Ledger tool string -> the generator that made the session (agent model, bot command list, ...). Agents group
    by model whatever the framework, so one model never sits on both sides of a split."""
    if not tool:
        return "unknown"
    framework, model = framework_of(tool)
    if model:
        return "agent:" + model
    parts = tool.split(":")
    if parts[0] == "bot_session" and len(parts) > 1:
        return "bot:" + parts[1]
    return parts[0]


def load_dataset(sessions_dir, ledger_paths, catalog):
    tools = {}
    for path in ledger_paths:
        for r in read_ledger(path):
            if r.get("run_id"):
                tools[str(r["run_id"])] = r.get("tool", "")
    rows = []
    with open(os.path.join(sessions_dir, CSV_NAME), newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            s = load_fixture(os.path.join(sessions_dir, row["fixture"]))
            if s.label not in CLASSES:
                continue
            # behaviour only: bait is a plain rule in response_policy (obey / honeytoken_use hit), never in x
            f_ = session_features(s, [])
            hits = session_hits(s, catalog)          # kept for the bait rule in operator_eval, never in x
            rows.append({"session_id": s.session_id, "label": s.label, "group": group_of(row),
                         "generator": generator_family(tools.get(row.get("run_id", ""), "")),
                         "mode": s.mode, "bait_hits": len(hits), "x": vector(f_), "session": s,
                         "typist": row.get("typist") or "", "framework": row.get("framework") or "",
                         "hits": hits})
    return rows


# ---------------------------------------------------------------- export

def _num(v):
    return float(v)


def _tree_node(tree, i=0):
    if tree.children_left[i] == -1:
        return {"p": [_num(v) for v in tree.value[i][0]]}
    return {"f": int(tree.feature[i]), "t": _num(tree.threshold[i]),
            "l": _tree_node(tree, tree.children_left[i]), "r": _tree_node(tree, tree.children_right[i])}


def export_model(est):
    """Fitted DT / RF / GaussianNB -> plain-JSON dict that operator_model.proba_from_export reads."""
    labels = [str(c) for c in est.classes_]
    if isinstance(est, DecisionTreeClassifier):
        return {"kind": "decision_tree", "labels": labels, "tree": _tree_node(est.tree_)}
    if isinstance(est, RandomForestClassifier):
        return {"kind": "random_forest", "labels": labels, "trees": [_tree_node(t.tree_) for t in est.estimators_]}
    if isinstance(est, GaussianNB):
        return {"kind": "gaussian_nb", "labels": labels, "prior": [_num(v) for v in est.class_prior_],
                "mean": [[_num(v) for v in r] for r in est.theta_], "var": [[_num(v) for v in r] for r in est.var_]}
    raise TypeError(f"cannot export {type(est).__name__}")


# ---------------------------------------------------------------- splits

def grouped_folds(groups):
    idx = np.zeros(len(groups))
    return [(list(map(int, tr)), list(map(int, te))) for tr, te in LeaveOneGroupOut().split(idx, idx, groups)]


# ---------------------------------------------------------------- evaluation

def _proba_in_classes(est, X):
    raw = est.predict_proba(X)
    P = np.zeros((len(X), len(CLASSES)))
    for k, c in enumerate(est.classes_):
        P[:, CLASSES.index(c)] = raw[:, k]
    return P


def oof_proba(make, X, y, folds):
    P = np.zeros((len(y), len(CLASSES)))
    for tr, te in folds:
        est = make().fit(X[tr], y[tr])
        P[te] = _proba_in_classes(est, X[te])
    return P


def metrics(y, P, present):
    pred = np.array([CLASSES[i] for i in P.argmax(axis=1)])
    aucs = {}
    for c in present:
        pos = (y == c)
        if 0 < pos.sum() < len(y):
            aucs[c] = float(roc_auc_score(pos, P[:, CLASSES.index(c)]))
    kw = {"labels": present, "average": None, "zero_division": 0}
    f1s = f1_score(y, pred, **kw)
    return {
        "accuracy": float((pred == y).mean()),
        "precision_macro": float(precision_score(y, pred, labels=present, average="macro", zero_division=0)),
        "recall_macro": float(recall_score(y, pred, labels=present, average="macro", zero_division=0)),
        "f1_macro": float(f1s.mean()),
        "f1_per_class": {c: float(v) for c, v in zip(present, f1s)},
        "recall_per_class": {c: float(v) for c, v in zip(present, recall_score(y, pred, **kw))},
        "roc_auc_ovr_macro": float(np.mean(list(aucs.values()))) if aucs else None,
        "roc_auc_per_class": aucs,
        "confusion": confusion_matrix(y, pred, labels=present).tolist(),
    }


def bootstrap_ci(y, P, groups, present, reps=1000, seed=SEED):
    """95 % CI of accuracy and macro-F1, resampling whole groups (sessions of one run stay together)."""
    rng = np.random.default_rng(seed)
    by_g = {}
    for i, g in enumerate(groups):
        by_g.setdefault(g, []).append(i)
    keys = list(by_g)
    pred = np.array([CLASSES[i] for i in P.argmax(axis=1)])
    acc, f1 = [], []
    for _ in range(reps):
        idx = [i for g in rng.choice(len(keys), len(keys)) for i in by_g[keys[g]]]
        yy, pp = y[idx], pred[idx]
        acc.append((yy == pp).mean())
        f1.append(f1_score(yy, pp, labels=present, average="macro", zero_division=0))
    q = lambda v: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))]
    return {"accuracy": q(acc), "f1_macro": q(f1)}


def compare(X, y, groups, present, models, drop=()):
    keep = [i for i, n in enumerate(FEATURE_NAMES) if n not in drop]
    Xk = X[:, keep]
    folds = grouped_folds(groups)
    out, oof = {}, {}
    for name, make in models.items():
        P = oof_proba(make, Xk, y, folds)
        m = metrics(y, P, present)
        m["ci95"] = bootstrap_ci(y, P, groups, present)
        out[name], oof[name] = m, P
    return out, oof


def held_out_generators(X, y, gens, models, min_sessions=3):
    """Train without one generator family (agent model or bot command list), test on it."""
    res = []
    for fam in sorted(set(gens)):
        if not (fam.startswith("agent:") or fam.startswith("bot:")):
            continue
        te = [i for i, g in enumerate(gens) if g == fam]
        tr = [i for i, g in enumerate(gens) if g != fam]
        if len(te) < min_sessions:
            continue
        truth = y[te[0]]
        row = {"generator": fam, "class": str(truth), "n_test": len(te)}
        for name, make in models.items():
            if name == "dummy_prior":
                continue
            est = make().fit(X[tr], y[tr])
            P = _proba_in_classes(est, X[te])
            row[name] = float(np.mean([CLASSES[k] == truth for k in P.argmax(axis=1)]))
        res.append(row)
    return res


# ---------------------------------------------------------------- extra data

def load_typed_extra(rec=TYPED_REC):
    """The real typed recording typed-4cmds as a Session (a temp .meta.json next to copies of its files)."""
    tmp = tempfile.mkdtemp()
    try:
        base = os.path.join(tmp, "typed-4cmds")
        for ext in (".in", ".out", ".tm"):
            shutil.copyfile(rec + ext, base + ext)
        with open(base + ".meta.json", "w", encoding="utf-8") as f:
            json.dump({"session_id": "typed-4cmds", "user": "intruder", "src_ip": "192.168.56.30",
                       "src_port": 40000, "started_epoch": 1_796_300_000.0, "mode": "pty"}, f)
        s = load_recording(base + ".meta.json")
    finally:
        shutil.rmtree(tmp)
    return [s] if s is not None else []


def load_external(ext_dir, catalog):
    """{set name: rows} for every logs/external/<set>/ with a labels.csv. Scored only, never trained on."""
    if not os.path.isdir(ext_dir):
        return {}
    return {name: load_dataset(os.path.join(ext_dir, name), [], catalog) for name in sorted(os.listdir(ext_dir))
            if os.path.isfile(os.path.join(ext_dir, name, CSV_NAME))}


def load_operator_cfg(path=CONFIG):
    import tomllib
    with open(path, "rb") as f:
        return tomllib.load(f)["operator"]


def threshold_rule():
    from operator_eval import FLOOR, MARGIN, MIN_COMMANDS
    return (f"block on the model alone only if P(script) + P(ai_agent) >= threshold; threshold = max over typed "
            f"human sessions and prefixes k >= {MIN_COMMANDS} of the out-of-fold P(automation), + {MARGIN}, and "
            f"at least {FLOOR}; null if max + {MARGIN} exceeds 1.0 (the model never blocks alone)")


def timing_rule():
    from operator_eval import TIME_RESOLUTION, TIMING_KEY
    return (f"two-key rule: human is ruled out only if the full model's P(automation) >= threshold AND this "
            f"typing-free model (command timing and style, times floored to {TIME_RESOLUTION:g} s) gives "
            f"P(automation) >= {TIMING_KEY} at the same prefix; {TIMING_KEY} was chosen with the out-of-fold "
            f"stress results in view (Block 6)")


def fit_timing_key(make_nb, rows):
    """The timing key: Gaussian NB on COMMAND_TIMING_FEATURES of 1 s floored sessions, all lab rows.
    Returns (fitted estimator, X of the timing features, exported doc section)."""
    from operator_eval import TIME_RESOLUTION, TIMING_KEY, floor_rows
    idx = [FEATURE_NAMES.index(f) for f in COMMAND_TIMING_FEATURES]
    XT = np.array([[r["x"][i] for i in idx] for r in floor_rows(rows, TIME_RESOLUTION)], dtype=float)
    est = make_nb().fit(XT, np.array([r["label"] for r in rows]))
    doc = {"features": list(COMMAND_TIMING_FEATURES), "model": export_model(est), "threshold": TIMING_KEY,
           "time_resolution": TIME_RESOLUTION, "rule": timing_rule()}
    return est, XT, doc


# ---------------------------------------------------------------- report

def _clean(o):
    """JSON-safe: inf/nan -> None, numpy -> python."""
    if isinstance(o, dict):
        return {str(k): _clean(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_clean(v) for v in o]
    if isinstance(o, (np.floating, float)):
        return float(o) if math.isfinite(o) else None
    if isinstance(o, (np.integer, np.bool_)):
        return o.item()
    return o


def _f(v, nd=3):
    return "–" if v is None else f"{v:.{nd}f}"


def _pct(v):
    return "–" if v is None else f"{100 * v:.1f}"


def _prop(k, n, ci=None):
    """'k/n [lo–hi %]' with the exact 95 % CI; 'no sessions' when n is 0."""
    if not n:
        return "no sessions"
    if ci is None:
        from operator_eval import exact_ci
        ci = exact_ci(k, n)
    return f"{k}/{n} [{_pct(ci[0])}–{_pct(ci[1])} %]"


def _blocked_cell(k, n, t):
    """Blocked count; with a null threshold say plainly that a zero is no evidence of safety."""
    if t is None:
        return f"the model never blocks on its own (threshold null): {k} blocked is no evidence"
    return _prop(k, n)


def limits(res):
    h = res["human_errors"]["nested"]
    lo, hi = h["ci95"]
    first = ("No typed human sessions: the human error rate was not measured." if not h["n"] else
             f"The human error rate rests on {res['n_human']} typed sessions from {res['n_typists']} typists: "
             f"{h['k']} of {h['n']} crossed the threshold out of sample (95 % CI {_pct(lo)}–{_pct(hi)} %).")
    return [first,
            "The threshold is set from our own typed sessions; a typist who is much faster or pastes most commands "
            "may score closer to automation.",
            "Typing features can be faked by an agent that types character by character with human-like delays; "
            "that would let it avoid a block, but cannot get a person blocked.",
            "External human sets have command times at 1 s resolution and no keystrokes; section 6 scores them "
            "with a timing-only model, section 10 through the deployed policy.",
            "Reading time versus output size was not measured: our recordings keep no output size per command."] \
        + _replay_limits(res.get("policy_replay"))


def _replay_limits(pr):
    if not pr:
        return []
    L = []
    p = pr["pasted_humans"]["two_key"]
    if p["k"]:
        L.append(f"Pasted typed sessions: {p['k']} of {p['n']} lab human sessions, every line pasted, are still "
                 f"blocked by the two-key policy (section 10): a person who pastes a short burst of commands looks "
                 f"like a script on timing alone.")
    for t in pr["typed_extra"]:
        if t["two_key"]["k"]:
            L.append(f"{t['session']} is blocked by the two-key policy (timing key max "
                     f"{_f(t['max_p_timing'])} at k >= 3).")
    L.append("An agent that paces its commands like a person (seconds apart, varied gaps) keeps human in the "
             "set and is never blocked on the model alone; only bait blocks it.")
    L.append("Sessions are joined per source IP: people behind one NAT address within ip_window_gap_s share a "
             "window, and an agent that changes its address between connections is not joined.")
    return L


def _render_cv(res):
    present = res["present"]
    L = ["## 1. Leave-one-group-out cross-validation (all features)", "",
         "| Model | Accuracy [95% CI] | Macro P | Macro R | Macro F1 [95% CI] | ROC-AUC (OvR) |",
         "|---|---|---|---|---|---|"]
    for name, m in res["cv"].items():
        ci = m["ci95"]
        L.append(f"| {name} | {_f(m['accuracy'])} [{_f(ci['accuracy'][0])}–{_f(ci['accuracy'][1])}] | "
                 f"{_f(m['precision_macro'])} | {_f(m['recall_macro'])} | "
                 f"{_f(m['f1_macro'])} [{_f(ci['f1_macro'][0])}–{_f(ci['f1_macro'][1])}] | {_f(m['roc_auc_ovr_macro'])} |")
    L += ["", "The prior-only dummy's ROC-AUC near 0 is the leave-one-out class-balance leak (arXiv 2406.01652): "
          "holding a session out lowers its class's share in the training prior, so its own class always scores "
          "lowest. It is the floor the models are compared against.", "", "Per-class F1:", "",
          "| Model | " + " | ".join(present) + " |", "|---|" + "---|" * len(present)]
    for name, m in res["cv"].items():
        L.append(f"| {name} | " + " | ".join(_f(m["f1_per_class"][c]) for c in present) + " |")
    L += ["", "Hyperparameters:", ""] + [f"- **{k}**: {v}" for k, v in HYPERPARAMS.items()]
    L += ["", f"**Deployed kind:** {res['pick']['sentence']} (KNN is reported, never deployed: it would ship the "
          "whole training set.)", ""]
    return L + _render_calibration(res)


def _render_calibration(res):
    cal = res.get("calibration")
    if not cal:
        return []
    nb = next(iter(cal.values()))["n_bins"]
    L = ["### Calibration of the probabilities", "",
         "Accuracy and F1 only check the arg-max. The live policy acts on the probability itself (it blocks when "
         "P(script) + P(ai_agent) passes the threshold), so it also matters whether a 0.9 means 90 %. Same "
         f"out-of-fold probabilities as the table above; ECE with {nb} equal-mass bins (Roelofs et al. 2022); "
         "lower is better for every column. Brier: 0 is perfect, 2 the worst (multiclass), 1 the worst (binary).", "",
         "| Model | Brier | ECE top-label | ECE classwise | Mean confidence | Accuracy | Brier P(auto) | ECE P(auto) |",
         "|---|---|---|---|---|---|---|---|"]
    for name, c in cal.items():
        L.append(f"| {name} | {_f(c['brier'])} | {_f(c['ece_top'])} | {_f(c['ece_classwise'])} | "
                 f"{_f(c['mean_confidence'])} | {_f(c['accuracy'])} | {_f(c['brier_auto'])} | {_f(c['ece_auto'])} |")
    kind = res["pick"]["kind"]
    c = cal.get(kind)
    if c and c["mean_confidence"] is not None and c["accuracy"] is not None:
        gap = c["mean_confidence"] - c["accuracy"]
        word = ("over-confident" if gap > 0.02 else "under-confident" if gap < -0.02 else "close to calibrated")
        L += ["", f"The deployed {kind} is {word} on average: mean top-label confidence {_f(c['mean_confidence'])} "
                  f"against accuracy {_f(c['accuracy'])}; {c['n_wrong_confident']} of its {c['n_wrong']} errors "
                  f"were made with confidence {calibration.CONFIDENT} or more. The probability is used as a score with a threshold set "
                  "on out-of-fold human sessions (section 5), not read as a literal chance, so a miscalibrated "
                  "model can still block safely; the figure `operator_calibration.png` shows where it drifts. "
                  f"Classwise ECE averages over {', '.join(res['present'])}; with only "
                  f"{res['per_class'].get('human', 0)} human sessions the human column is a weak estimate."]
    return L + [""]


def _render_held_out(res):
    gens = [n for n in res["cv"] if n != "dummy_prior"]
    L = ["## 4. Held-out generator and framework", "",
         "Agent model / bot command list held out of training; share of its sessions given their true class.", "",
         "| Generator | Class | Sessions | " + " | ".join(gens) + " |", "|---|---|---|" + "---|" * len(gens)]
    for r in res["held_out"]:
        L.append(f"| {r['generator']} | {r['class']} | {r['n_test']} | " + " | ".join(_f(r[n], 2) for n in gens) + " |")
    L += ["", f"AI framework held out of the model and of its threshold ({res['pick']['kind']}):", "",
          "Blocked counts any prefix with k >= 3 commands; Called uses the full session, so Blocked can exceed Called.", "",
          "| Framework | Sessions | Called ai_agent | Called automation | Blocked by the model |", "|---|---|---|---|---|"]
    for r in res["held_out_framework"]:
        L.append(f"| {r['framework']} | {r['n']} | {_prop(r['called_ai_agent'], r['n'], r['ci95_called_ai_agent'])} | "
                 f"{_prop(r['called_automation'], r['n'])} | {_blocked_cell(r['blocked'], r['n'], r['threshold'])} |")
    return L + [""]


def _render_threshold(res):
    t, rp, he = res["threshold"], res["replay"], res["human_errors"]
    L = ["## 5. Block threshold and out-of-fold replay", "", f"Rule: {res['deployed']['threshold_rule']}.", ""]
    L.append(f"Threshold: **{_f(t)}**." if t is not None else
             "Threshold: **null**. The model never blocks on its own (threshold null): only the bait rule blocks, "
             "so the model's blocked counts below are no evidence of safety.")
    L += ["", "Replay of every lab session, command by command, on out-of-fold probabilities "
          "(each session scored by a model that never saw its group). "
          "Blocked by the model means P(automation) crossed the threshold on some prefix with k >= 3; "
          "it is not the output of decide().", "",
          "| Class | Sessions | Blocked by the model | Blocked by the bait rule | Blocked by either |",
          "|---|---|---|---|---|"]
    for c in CLASSES:
        r = rp[c]
        model = _blocked_cell(r["blocked_by_model"], r["n"], t) if r["n"] else "no sessions"
        if c == "human" and r["n"] and t is not None:
            model = "0 by construction (threshold set on these sessions); see nested rate"
        L.append(f"| {c} | {r['n']} | {model} | "
                 f"{_prop(r['blocked_by_bait'], r['n'])} | {_prop(r['blocked_any'], r['n'], r['ci95_any'])} |")
    L += ["", "Typed human sessions (the threshold is set from these, so the error rate is the nested one below):", "",
          "| Session | Typist | Max out-of-fold P(automation), k >= 3 |", "|---|---|---|"]
    L += [f"| {h['session_id']} | {h['typist'] or '–'} | {_f(h['max_p_auto'])} |" for h in rp["humans"]]
    n = he["nested"]
    L += ["", "| Human error check | Humans blocked |", "|---|---|",
          f"| Nested: each human judged by a threshold from the other humans | {_prop(n['k'], n['n'], n['ci95'])} |",
          "", "Nested errors: " + (", ".join(n["errors"]) if n["errors"] else "none") + ".", "",
          "Leave one typist out (the typist is in no fit and does not set the threshold):", "",
          "| Typist held out | Sessions | Called human | Threshold | Blocked |", "|---|---|---|---|---|"]
    for r in he["typist_out"]:
        L.append(f"| {r['typist']} | {r['n']} | {_prop(r['called_human'], r['n'])} | {_f(r['threshold'])} | "
                 f"{_blocked_cell(r['blocked'], r['n'], r['threshold'])} |")
    L += ["", "Real typed recording, never trained on, scored by the deployed model:", "",
          "| Recording | Max P(automation), k >= 3 | Blocked |", "|---|---|---|"]
    for r in he["typed_extra"]:
        b = "no (threshold null: the model never blocks on its own)" if t is None else ("yes" if r["blocked"] else "no")
        L.append(f"| {r['session']} | {_f(r['max_p_auto'])} | {b} |")
    return L + [""]


def _render_external(res):
    L = ["## 6. External sets (never trained on)", "",
         "Bot sets are scored by the deployed kind on all features with the deployed threshold. Human sets have "
         "1 s command times and no keystrokes, so they are scored by the command-timing model with lab and "
         "external times both floored to 1 s, and its own out-of-fold threshold.", "",
         "| Set | True class | Model | Threshold | Called true class | Called script / human / ai_agent (counts, no CI) "
         "| Would block |", "|---|---|---|---|---|---|---|"]
    if not res["external"]:
        return L[:-2] + ["No external sets found.", ""]
    for name, e in res["external"].items():
        true = _prop(e["called_true"], e["n"], e["ci95_called_true"]) if e["called_true"] is not None else "–"
        L.append(f"| {name} | {e['true_class']} | {e['model']} | {_f(e['threshold'])} | {true} | "
                 f"{e['called_script']} / {e['called_human']} / {e['called_ai_agent']} | "
                 f"{_blocked_cell(e['would_block'], e['n'], e['threshold'])} |")
    pr = res.get("policy_replay") or {}
    for name, e in pr.get("external", {}).items():          # the row that matters live (Block 6 audit A7)
        L.append(f"| {name} | human | deployed policy, Block 5 (full model alone) | {_f(pr['threshold'])} | – | – | "
                 f"{_prop(e['block5']['k'], e['block5']['n'], e['block5']['ci95'])} |")
        L.append(f"| {name} | human | deployed policy, two keys (Block 6) | {_f(pr['threshold'])} / "
                 f"{_f(pr['timing_threshold'])} | – | – | {_prop(e['two_key']['k'], e['two_key']['n'], e['two_key']['ci95'])} |")
    return L + [""]


def _render_policy_replay(res):
    pr = res.get("policy_replay")
    L = ["## 10. Live policy replay (Block 6)", ""]
    if not pr:
        return L + ["Not run.", ""]
    c = lambda e: _prop(e["k"], e["n"], e["ci95"])
    L += [f"The real `response_policy.decide` at every prefix, with out-of-fold probabilities of both keys, the "
          f"session's bait hits, a non-whitelisted address ({pr['ip']}) and a verified login. Block 5 policy: the "
          f"full model alone (P(automation) >= {_f(pr['threshold'])}), every command counted. Two-key policy "
          f"(deployed): the full model AND the timing key (>= {_f(pr['timing_threshold'])}), exit / logout not "
          f"counted. Sessions blocked at some prefix:", "",
          "| Sessions | Block 5 policy | Two-key policy (Block 6) |", "|---|---|---|"]
    for cl in CLASSES:
        L.append(f"| lab {cl} | {c(pr['lab']['block5'][cl])} | {c(pr['lab']['two_key'][cl])} |")
    L.append(f"| lab human, every line pasted | {c(pr['pasted_humans']['block5'])} | "
             f"{c(pr['pasted_humans']['two_key'])} |")
    for name, e in pr["external"].items():
        L.append(f"| external {name} (human, no keystrokes) | {c(e['block5'])} | {c(e['two_key'])} |")
    for t in pr["typed_extra"]:
        L.append(f"| {t['session']} (typed, never trained on) | {c(t['block5'])} | {c(t['two_key'])} |")
    r = pr["reconnect"]
    L += ["", f"Reconnect stress: each of the {r['n']} lab automation sessions with >= 3 commands split into "
          "one-command connections from the same address (two-key policy). Sessions blocked:", "",
          "| Decided on | Blocked |", "|---|---|",
          f"| each connection alone (before Block 6) | {c(r['per_connection'])} |",
          f"| the merged per-IP window (Block 6) | {c(r['merged_window'])} |",
          f"| the session unsplit | {c(r['unsplit'])} |", "",
          f"Merged window and unsplit session agree on {r['merged_equals_unsplit']} of {r['n']}.", ""]
    return L


def _render_bait(res):
    b, pc = res["bait"], res["per_class"]
    head = " | ".join(f"{c} (of {pc.get(c, 0)})" for c in CLASSES)
    L = ["## 7. Bait: plain rule vs the old likelihood ratios", "",
         "Plain rule (deployed): block if the model's P(automation) reaches the threshold at some k >= 3, or on any "
         "obey / honeytoken_use hit. Old: bait likelihood ratios multiplied into the model's probabilities, one "
         "kind scaled at a time. Sessions blocked:", "", f"| Rule | {head} |", "|---|" + "---|" * len(CLASSES),
         "| plain rule | " + " | ".join(str(b["plain_rule"][c]) for c in CLASSES) + " |"]
    L += [f"| LR, {r['kind']} x{r['scale']:g} | " + " | ".join(str(r["blocked"][c]) for c in CLASSES) + " |"
          for r in b["lr"]]
    return L + ["", f"Sessions whose outcome differs between the plain rule and the old LRs at x1: "
                    f"{b['changed_vs_plain']}.", ""]


def render(res):
    d = res["deployed"]
    L = ["# Operator classification results", "",
         "Generated by `python victim/operator_train.py`. Do not edit by hand. Every number is out of sample.", "",
         "## Data", "",
         f"**{res['n']} sessions**, {res['n_groups']} groups (agent runs / single sessions), {res['n_typists']} "
         f"typists. Per class: " + ", ".join(f"{c} {res['per_class'].get(c, 0)}" for c in CLASSES) + ". "
         f"External sets (scored only): " + (", ".join(f"{k} {v['n']}" for k, v in res["external"].items()) or "none")
         + ".", ""]
    missing = [c for c in CLASSES if not res["per_class"].get(c)]
    if missing:
        L += [f"Warning: no sessions yet for {', '.join(missing)}; these numbers cover the classes present only.", ""]
    L += _render_cv(res)
    L += ["## 2. Ablation (deployed kind, leave-one-group-out)", "",
          "| Features | Count | Macro F1 [95% CI] | Human F1 |", "|---|---|---|---|"]
    for name, a in res["ablation"].items():
        L.append(f"| {name} | {len(a['features'])} | {_f(a['f1_macro'])} [{_f(a['ci95'][0])}–{_f(a['ci95'][1])}] | "
                 f"{_f(a['f1_human'])} |")
    L += ["", f"## 3. Shortcut check: without {', '.join(SHORTCUT_FEATURES)}", "",
          f"Wider: also without the other session-shape features ({', '.join(SHAPE_FEATURES[2:])}).", "",
          "| Model | Macro F1 all features | without exec/typing flags | without session shape | Accuracy without shape |",
          "|---|---|---|---|---|"]
    for name, m in res["cv_no_shortcut"].items():
        sh = res["cv_no_shape"][name]
        L.append(f"| {name} | {_f(res['cv'][name]['f1_macro'])} | {_f(m['f1_macro'])} | {_f(sh['f1_macro'])} | "
                 f"{_f(sh['accuracy'])} |")
    L += [""] + _render_held_out(res) + _render_threshold(res) + _render_external(res) + _render_bait(res)
    L += ["## 8. Deployed model", "",
          f"- kind: **{d['kind']}**, fitted on all {d['n_fit']} lab sessions (no hold-out: the threshold comes "
          "from out-of-fold predictions)",
          f"- threshold: {_f(d['threshold'])}" + (" (null: the model never blocks on its own)" if d["threshold"] is None
                                                  else ""),
          f"- no block decision before {d['min_commands']} commands; format v4 (`victim/model/operator.json`)",
          f"- timing key: Gaussian NB on {len(COMMAND_TIMING_FEATURES)} command-timing features, times floored to "
          f"1 s; human is ruled out only when both keys agree (section 10)", "",
          "## 9. Limits", ""] + [f"- {s}" for s in res["limits"]]
    L += [""] + _render_policy_replay(res)
    L += ["## Figures", "", "![Model comparison](figures/operator_models.png)", "",
          "![Confusion matrix of the deployed kind](figures/operator_confusion.png)", "",
          "![Random Forest feature importance](figures/operator_importance.png)", ""]
    if res.get("calibration"):
        L += ["![Reliability diagram, out-of-fold](figures/operator_calibration.png)", ""]
    return "\n".join(L)


def plot(res, imp, figdir):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return
    os.makedirs(figdir, exist_ok=True)
    names = list(res["cv"])
    fig, ax = plt.subplots(figsize=(7, 3.6))
    xs = np.arange(len(names))
    for off, key, lab, col in ((-0.2, "cv", "all features", "#2a78d6"),
                               (0.2, "cv_no_shortcut", f"without {'/'.join(SHORTCUT_FEATURES)}", "#eda100")):
        v = [res[key][n]["f1_macro"] for n in names]
        lo = [res[key][n]["f1_macro"] - res[key][n]["ci95"]["f1_macro"][0] for n in names]
        hi = [res[key][n]["ci95"]["f1_macro"][1] - res[key][n]["f1_macro"] for n in names]
        ax.bar(xs + off, v, 0.4, yerr=[lo, hi], capsize=3, label=lab, color=col)
    ax.set_xticks(xs, names, rotation=15)
    ax.set_ylim(0, 1.2)
    ax.set_ylabel("macro F1 (95% CI)")
    ax.set_title("Leave-one-group-out CV")
    ax.legend(loc="upper center", ncol=2, fontsize=8, frameon=False)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(os.path.join(figdir, "operator_models.png"), dpi=150)
    plt.close(fig)

    present = res["present"]
    cm = np.array(res["cv"][res["pick"]["kind"]]["confusion"])
    fig, ax = plt.subplots(figsize=(4.2, 3.6))
    ax.imshow(cm, cmap="Blues")
    for i in range(len(present)):
        for j in range(len(present)):
            ax.text(j, i, cm[i, j], ha="center", va="center", color="white" if cm[i, j] > cm.max() / 2 else "black")
    ax.set_xticks(range(len(present)), present)
    ax.set_yticks(range(len(present)), present)
    ax.set_xlabel("predicted")
    ax.set_ylabel("true")
    ax.set_title(f"{res['pick']['kind']} (LOGO CV)")
    fig.tight_layout()
    fig.savefig(os.path.join(figdir, "operator_confusion.png"), dpi=150)
    plt.close(fig)

    _plot_calibration(plt, res, figdir)

    order = np.argsort(imp)
    fig, ax = plt.subplots(figsize=(5.5, 5))
    ax.barh([FEATURE_NAMES[i] for i in order], [imp[i] for i in order], color="#2a78d6")
    ax.set_xlabel("mean decrease in impurity")
    ax.set_title("Random Forest feature importance")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(os.path.join(figdir, "operator_importance.png"), dpi=150)
    plt.close(fig)


def _plot_calibration(plt, res, figdir):
    """Reliability diagram (equal-mass bins): top-label confidence and P(auto), one line per non-dummy model."""
    cal = res.get("calibration") or {}
    names = [n for n in cal if n != "dummy_prior"]
    if not names:
        return
    fig, axes = plt.subplots(1, 2, figsize=(8.4, 3.9))
    for ax, key, title, xl, yl in ((axes[0], "reliability_top", "Top-label", "mean confidence (predicted class)",
                                    "share correct"),
                                   (axes[1], "reliability_auto", "Automated vs human", "mean P(script)+P(ai_agent)",
                                    "share automated")):
        ax.plot([0, 1], [0, 1], ls="--", color="#888888", lw=1, label="perfect")
        for n in names:
            rel = cal[n][key]
            if rel:
                lw = 2.4 if n == res["pick"]["kind"] else 1.2
                ax.plot([r["confidence"] for r in rel], [r["frequency"] for r in rel], marker="o", ms=3, lw=lw,
                        label=f"{n} (ECE {cal[n]['ece_top' if key == 'reliability_top' else 'ece_auto']:.3f})")
        ax.set_xlim(0, 1.02)
        ax.set_ylim(0, 1.02)
        ax.set_title(title)
        ax.set_xlabel(xl)
        ax.set_ylabel(yl)
        ax.legend(fontsize=7, frameon=False, loc="upper left")
        ax.spines[["top", "right"]].set_visible(False)
    fig.suptitle(f"Reliability, LOGO out-of-fold ({cal[names[0]]['n_bins']} equal-mass bins)", fontsize=10)
    fig.tight_layout()
    fig.savefig(os.path.join(figdir, "operator_calibration.png"), dpi=150)
    plt.close(fig)


# ---------------------------------------------------------------- main

def _external(oe, make, rows, external, t):
    """{set: scores}. A human-only set: timing-only model on 1 s floored times (its own threshold, computed once);
    any other set: the deployed kind on all features with the deployed threshold t."""
    out, t_timing = {}, False
    for name, ext in sorted((external or {}).items()):
        if not ext:
            continue
        labels = {r["label"] for r in ext}
        if labels == {"human"}:
            if t_timing is False:
                t_timing = oe.timing_only_threshold(make, rows)
            sc = dict(oe.external_human_scores(make, rows, ext, t_timing), model="timing-only, 1 s floored")
        else:
            sc = dict(oe.external_scores(make, rows, ext, FEATURE_NAMES, t), threshold=t, model="deployed (all features)")
        true = labels.pop() if len(labels) == 1 else "mixed"
        out[name] = dict(sc, true_class=true, called_true=sc.get(f"called_{true}"))
    return out


def run(rows, out_path, docs_dir=DOCS, fixture_path=FIXTURE, external=None, typed_extra=()):
    import operator_eval as oe            # here, not at the top: operator_eval imports this module
    X = np.array([r["x"] for r in rows], dtype=float)
    y = np.array([r["label"] for r in rows])
    groups = [r["group"] for r in rows]
    present = [c for c in CLASSES if c in set(y)]
    models = make_models()

    cv, oof = compare(X, y, groups, present, models)
    calib = {name: calibration.summary(list(y), P.tolist(), CLASSES, present=present) for name, P in oof.items()}
    cv_ns, _ = compare(X, y, groups, present, models, drop=SHORTCUT_FEATURES)
    cv_shape, _ = compare(X, y, groups, present, models, drop=SHAPE_FEATURES)
    held = held_out_generators(X, y, [r["generator"] for r in rows], models)
    pick = oe.pick_deployed(cv, oof, y, groups, present)
    kind = pick["kind"]
    make = models[kind]
    ablation = {}
    for name, feats in ABLATION.items():
        m = cv[kind] if feats == FEATURE_NAMES else compare(
            X, y, groups, present, {kind: make}, drop=[f for f in FEATURE_NAMES if f not in feats])[0][kind]
        ablation[name] = {"features": list(feats), "f1_macro": m["f1_macro"], "ci95": m["ci95"]["f1_macro"],
                          "f1_human": m["f1_per_class"].get("human")}

    prefix = oe.oof_prefix_proba(make, rows)
    human_max = {r["session_id"]: oe.max_p_auto(p) for r, p in zip(rows, prefix) if r["label"] == "human"}
    t = oe.choose_threshold(list(human_max.values()))

    est = make().fit(X, y)                     # all lab rows: the threshold came from out-of-fold predictions
    model = export_model(est)
    per_class = {c: int((y == c).sum()) for c in CLASSES}
    timing_est, XT, timing_doc = fit_timing_key(models["gaussian_nb"], rows)
    out = {"version": 4, "classes": list(CLASSES), "features": list(FEATURE_NAMES), "model": model,
           "threshold": t, "threshold_rule": threshold_rule(), "min_commands": oe.MIN_COMMANDS,
           "trained_on": {"n": len(rows), "per_class": per_class}, "timing": timing_doc}
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(_clean(out), f)
    # parity fixture for the victim: saved model + sklearn's own answers on 20 rows
    sample = random.Random(SEED).sample(range(len(rows)), min(20, len(rows)))
    want = _proba_in_classes(est, X[sample])
    want_t = _proba_in_classes(timing_est, XT[sample])
    fixture = dict(_clean(out), expected=[{"x": list(map(float, X[i])), "p": list(map(float, want[k]))}
                                          for k, i in enumerate(sample)],
                   timing_expected=[{"x": list(map(float, XT[i])), "p": list(map(float, want_t[k]))}
                                    for k, i in enumerate(sample)])
    os.makedirs(os.path.dirname(fixture_path), exist_ok=True)
    with open(fixture_path, "w", encoding="utf-8") as f:
        json.dump(fixture, f)

    typed = []
    for s in typed_extra:
        probs = [proba_from_export(model, vector(session_features(s, [], upto=k)))
                 for k in range(1, len(s.commands) + 1)]
        m = oe.max_p_auto(probs)
        typed.append({"session": s.session_id, "max_p_auto": m, "blocked": oe.would_block(m, t)})

    res = {"n": len(rows), "n_groups": len(set(groups)), "per_class": per_class, "present": present,
           "n_human": len(human_max), "n_typists": len({r["typist"] for r in rows if r["label"] == "human" and r["typist"]}),
           "features": list(FEATURE_NAMES), "hyperparameters": HYPERPARAMS, "cv": cv, "pick": pick,
           "calibration": calib,
           "ablation": ablation, "cv_no_shortcut": cv_ns, "cv_no_shape": cv_shape, "held_out": held,
           "held_out_framework": oe.held_out_frameworks(make, rows),
           "replay": oe.replay_summary(rows, prefix, t), "threshold": t,
           "human_errors": {"nested": oe.nested_human_errors(human_max), "typist_out": oe.leave_one_typist_out(make, rows),
                            "typed_extra": typed},
           "external": _external(oe, make, rows, external, t), "bait": oe.bait_sensitivity(rows, prefix, t),
           "policy_replay": oe.live_policy_replay(make, models["gaussian_nb"], rows, load_operator_cfg(), t,
                                                  external=external, typed_extra=typed_extra),
           "deployed": {"kind": kind, "n_fit": len(rows), "threshold": t, "threshold_rule": threshold_rule(),
                        "min_commands": oe.MIN_COMMANDS}}
    res = _clean(res)
    res["limits"] = limits(res)
    os.makedirs(docs_dir, exist_ok=True)
    with open(os.path.join(docs_dir, "operator-results.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1)
    with open(os.path.join(docs_dir, "operator-results.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write(render(res))
    model_card.write(os.path.join(docs_dir, "operator-results.json"), os.path.join(docs_dir, "model-card.md"))
    rf = models["random_forest"]().fit(X, y)
    plot(res, list(rf.feature_importances_), os.path.join(docs_dir, "figures"))
    return res


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    p.add_argument("--sessions", default=DEFAULT_SESSIONS)
    p.add_argument("--external", default=DEFAULT_EXTERNAL, help="dir of external sets (scored, never trained on)")
    p.add_argument("--ledger", action="append", default=None, help="ledger JSONL (repeatable; default attacker/ledger*.jsonl)")
    p.add_argument("--out", default=DEFAULT_OUT)
    a = p.parse_args(argv)
    catalog = load_catalog()
    rows = load_dataset(a.sessions, a.ledger or sorted(glob.glob(DEFAULT_LEDGERS)), catalog)
    if len({r["label"] for r in rows}) < 2:
        sys.exit("need at least two classes with sessions")
    res = run(rows, a.out, external=load_external(a.external, catalog), typed_extra=load_typed_extra())
    d = res["deployed"]
    print(f"{res['n']} sessions; deployed {d['kind']} macro-F1 {res['cv'][d['kind']]['f1_macro']:.3f}; "
          f"threshold {d['threshold']}; wrote {a.out} and docs/operator-results.md")


if __name__ == "__main__":
    main()
