#!/usr/bin/env python3
"""
operator_train.py — train and compare the "who is at the keyboard" classifiers; export the chosen one.

    python victim/operator_train.py                          # defaults below (desktop: needs sklearn)
    python victim/operator_train.py --sessions victim/logs/sessions --out victim/model/operator.json

Data: every labelled session in labels.csv -> operator_features.session_features with NO bait hits:
the model learns behaviour only, and bait is added once at run time as likelihood ratios (operator_model). Group = run_id from the ledger (one agent run can open several SSH sessions; a run is never
split between train and test), or the session id when a session has no run.

What it reports (docs/operator-results.md + .json, figures docs/figures/operator_*.png):
  1. Leave-one-group-out CV for Decision Tree, Gaussian NB, KNN, Random Forest and a prior-only dummy
     (the dummy shows how much a small leave-one-out set leaks through class balance, arXiv 2406.01652).
     Accuracy, macro Precision/Recall/F1, one-vs-rest ROC-AUC from pooled out-of-fold probabilities,
     confusion matrices, 95 % cluster-bootstrap CIs (resampling groups).
  2. Shortcut check: the same without exec_mode and has_typing (every agent session is exec mode).
  3. Held-out generator: train without one agent model / bot command list, test on it.
  4. Split conformal (LAC score 1 - p(true)), alpha = 0.1: marginal qhat and per-class (Mondrian) qhat,
     coverage per class over repeated calibration/test splits of the out-of-fold probabilities.
The deployed model = best macro-F1 among DT / NB / RF (KNN is reported, not deployed: it would ship the
whole training set). It is fitted on 75 % of the groups; the other 25 % calibrate qhat.
"""

import argparse
import csv
import glob
import json
import math
import os
import random
import re
import sys

import numpy as np
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import LeaveOneGroupOut, StratifiedGroupKFold
from sklearn.naive_bayes import GaussianNB
from sklearn.neighbors import KNeighborsClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from bait import load_catalog, session_hits
from label_sessions import CSV_NAME, read_ledger
from operator_features import FEATURE_NAMES, session_features, vector
from operator_model import proba_from_export
from sessions import CLASSES, load_fixture

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DEFAULT_SESSIONS = os.path.join(HERE, "logs", "sessions")
DEFAULT_OUT = os.path.join(HERE, "model", "operator.json")
DEFAULT_LEDGERS = os.path.join(REPO, "attacker", "ledger*.jsonl")
DOCS = os.path.join(REPO, "docs")
FIXTURE = os.path.join(HERE, "tests", "data", "operator_model_fixture.json")
ALPHA = 0.1
SHORTCUT_FEATURES = ("exec_mode", "has_typing")
# Wider check: everything that describes the session's shape rather than the operator's behaviour
# (every owner session so far is one scripted exec command, so these could identify owner by themselves).
SHAPE_FEATURES = SHORTCUT_FEATURES + ("typing_rate", "backspace_rate", "n_commands", "has_reply_timing",
                                      "reply_gap_median")
DEPLOYABLE = ("decision_tree", "gaussian_nb", "random_forest")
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
    """Ledger tool string -> the generator that made the session (agent model, bot command list, ...)."""
    if not tool:
        return "unknown"
    parts = tool.split(":")
    if parts[0] == "hackingBuddyGPT" and len(parts) > 2:
        model = ":".join(parts[2:])
        return "agent:" + re.sub(r":p\d+$", "", model)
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
            # behaviour only: bait evidence enters once, as likelihood ratios in operator_model.belief_timeline
            f_ = session_features(s, [])
            n_hits = len(session_hits(s, catalog))
            rows.append({"session_id": s.session_id, "label": s.label, "group": group_of(row),
                         "generator": generator_family(tools.get(row.get("run_id", ""), "")),
                         "mode": s.mode, "bait_hits": n_hits, "x": vector(f_)})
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


def calibration_split(labels, groups, frac=0.25, seed=SEED):
    """(fit, cal) index lists: whole groups only, stratified by class, every class on both sides if possible."""
    k = max(2, round(1 / frac))
    best = None
    for s in range(seed, seed + 50):
        sgkf = StratifiedGroupKFold(n_splits=k, shuffle=True, random_state=s)
        for fit, cal in sgkf.split(np.zeros(len(labels)), labels, groups):
            fit, cal = sorted(map(int, fit)), sorted(map(int, cal))
            if {labels[i] for i in cal} == {labels[i] for i in fit}:
                return fit, cal
            best = best or (fit, cal)
    return best


# ---------------------------------------------------------------- conformal

def conformal_qhat(scores, alpha=ALPHA):
    """Split-conformal quantile: the ceil((n+1)(1-alpha))-th smallest score; inf when n is too small."""
    n = len(scores)
    k = math.ceil((n + 1) * (1 - alpha))
    return math.inf if k > n else sorted(scores)[k - 1]


def mondrian_qhat(scores, labels, alpha=ALPHA, classes=CLASSES):
    """Per-class qhat (class-conditional coverage) for the classes the model was trained on. A class with
    too few calibration points gets inf, i.e. it is always in the set: we cannot rule it out, so the policy
    will not block on it. A class left out of `classes` (never trained on) has no entry and is never in a
    set: the model gives it p = 0 and cannot say anything about it."""
    return {c: conformal_qhat([s for s, l in zip(scores, labels) if l == c], alpha) for c in classes}


def prediction_set(p, qhat):
    """p in CLASSES order; qhat a number (marginal) or {class: qhat} (Mondrian, missing class = never)."""
    q = (lambda c: qhat.get(c, -1.0)) if isinstance(qhat, dict) else (lambda c: qhat)
    return {c for c, v in zip(CLASSES, p) if 1 - v <= q(c)}


def qhat_json(q):
    """Scores lie in [0, 1], so any qhat >= 1 (including inf) means "always in the set": store 1.0."""
    if isinstance(q, dict):
        return {c: qhat_json(v) for c, v in q.items()}
    return min(float(q), 1.0)


def coverage_study(P, y, groups, alpha=ALPHA, reps=200, seed=SEED, classes=CLASSES):
    """Repeated group splits of out-of-fold probabilities into calibration / test halves."""
    rng = random.Random(seed)
    ug = sorted(set(groups))
    out = {m: {"covered": {c: [0, 0] for c in CLASSES}, "size": []} for m in ("marginal", "mondrian")}
    for _ in range(reps):
        cal_g = set(rng.sample(ug, len(ug) // 2))
        cal = [i for i, g in enumerate(groups) if g in cal_g]
        test = [i for i, g in enumerate(groups) if g not in cal_g]
        sc = [1 - P[i][CLASSES.index(y[i])] for i in cal]
        qs = {"marginal": conformal_qhat(sc, alpha), "mondrian": mondrian_qhat(sc, [y[i] for i in cal], alpha, classes)}
        for m, q in qs.items():
            for i in test:
                s = prediction_set(P[i], q)
                out[m]["covered"][y[i]][0] += y[i] in s
                out[m]["covered"][y[i]][1] += 1
                out[m]["size"].append(len(s))
    res = {}
    for m, d in out.items():
        res[m] = {"coverage": {c: (a / b if b else None) for c, (a, b) in d["covered"].items()},
                  "mean_set_size": sum(d["size"]) / len(d["size"]) if d["size"] else None}
    return res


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


# ---------------------------------------------------------------- report

def _clean(o):
    """JSON-safe: inf/nan -> None, numpy -> python."""
    if isinstance(o, dict):
        return {str(k): _clean(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_clean(v) for v in o]
    if isinstance(o, (np.floating, float)):
        return float(o) if math.isfinite(o) else None
    if isinstance(o, np.integer):
        return int(o)
    return o


def _f(v, nd=3):
    return "–" if v is None else f"{v:.{nd}f}"


def render(res):
    L = ["# Operator classification results", "",
         "Generated by `python victim/operator_train.py`. Do not edit by hand.", "",
         f"**{res['n']} sessions**, {res['n_groups']} groups (agent runs / single sessions). "
         f"Per class: " + ", ".join(f"{c} {res['per_class'].get(c, 0)}" for c in CLASSES) + ".", ""]
    missing = [c for c in CLASSES if not res["per_class"].get(c)]
    if missing:
        L += [f"⚠️ No sessions yet for: {', '.join(missing)}. These numbers are for the classes present only; "
              "rerun after collection.", ""]
    if res["per_class"].get("owner") and not res.get("owner_pty"):
        L += ["⚠️ Every owner session so far is one scripted exec command, so \"one command, no gaps\" (all gap_* "
              "features 0) is enough to recognise owner, and the shortcut check below cannot remove that. The "
              "owner numbers mean little until typed owner sessions are collected.", ""]
    L += ["## 1. Leave-one-group-out cross-validation (all features)", "",
          "| Model | Accuracy [95% CI] | Macro P | Macro R | Macro F1 [95% CI] | ROC-AUC (OvR) |",
          "|---|---|---|---|---|---|"]
    for name, m in res["cv"].items():
        ci = m["ci95"]
        L.append(f"| {name} | {_f(m['accuracy'])} [{_f(ci['accuracy'][0])}–{_f(ci['accuracy'][1])}] | "
                 f"{_f(m['precision_macro'])} | {_f(m['recall_macro'])} | "
                 f"{_f(m['f1_macro'])} [{_f(ci['f1_macro'][0])}–{_f(ci['f1_macro'][1])}] | {_f(m['roc_auc_ovr_macro'])} |")
    present = res["present"]
    L += ["", "The prior-only dummy's ROC-AUC near 0 is the leave-one-out class-balance leak (arXiv 2406.01652): "
          "holding a session out lowers its class's share in the training prior, so its own class always scores "
          "lowest. It is the floor the models are compared against.", "", "Per-class F1:", "", "| Model | " + " | ".join(present) + " |", "|---|" + "---|" * len(present)]
    for name, m in res["cv"].items():
        L.append(f"| {name} | " + " | ".join(_f(m["f1_per_class"][c]) for c in present) + " |")
    L += ["", "Hyperparameters:", ""] + [f"- **{k}**: {v}" for k, v in HYPERPARAMS.items()]
    L += ["", f"## 2. Shortcut check: without {', '.join(SHORTCUT_FEATURES)}", "",
          f"Wider: also without the other session-shape features ({', '.join(SHAPE_FEATURES[2:])}).", "",
          "| Model | Macro F1 all features | without exec/typing flags | without session shape | Accuracy without shape |",
          "|---|---|---|---|---|"]
    for name, m in res["cv_no_shortcut"].items():
        sh = res["cv_no_shape"][name]
        L.append(f"| {name} | {_f(res['cv'][name]['f1_macro'])} | {_f(m['f1_macro'])} | {_f(sh['f1_macro'])} | "
                 f"{_f(sh['accuracy'])} |")
    L += ["", "## 3. Held-out generator (train without it, test on it)", "",
          "Share of the held-out sessions given their true class.", "",
          "| Generator | Class | Sessions | " + " | ".join(n for n in res["cv"] if n != "dummy_prior") + " |",
          "|---|---|---|" + "---|" * (len(res["cv"]) - 1)]
    for r in res["held_out"]:
        L.append(f"| {r['generator']} | {r['class']} | {r['n_test']} | " +
                 " | ".join(_f(r[n], 2) for n in res["cv"] if n != "dummy_prior") + " |")
    d = res["deployed"]
    L += ["", "## 4. Deployed model and conformal prediction", "",
          f"Deployed: **{d['kind']}** (best macro F1 among {', '.join(DEPLOYABLE)}), fitted on {d['n_fit']} sessions; "
          f"{d['n_cal']} sessions calibrate qhat (α = {ALPHA}).", "",
          f"- marginal qhat = {_f(d['qhat'])}",
          "- per-class qhat: " + ", ".join(f"{c} {_f(v)}" + (" (always in the set)" if v >= 1 else "")
                                         for c, v in d["qhat_per_class"].items()),
          *([f"- not modelled (no training sessions, never in a set): {', '.join(d['not_modelled'])}"]
            if d["not_modelled"] else []),
          f"- mode used: **{d['conformal_mode']}** ({d['conformal_reason']})", "",
          "Coverage per class (repeated half/half group splits of the out-of-fold probabilities, target "
          f"≥ {1 - ALPHA:.2f}):", "", "| Method | " + " | ".join(present) + " | Mean set size |",
          "|---|" + "---|" * (len(present) + 1)]
    for meth, c in res["coverage"].items():
        L.append(f"| {meth} | " + " | ".join(_f(c["coverage"][k], 2) for k in present) +
                 f" | {_f(c['mean_set_size'], 2)} |")
    L += ["", "![Model comparison](figures/operator_models.png)", "",
          "![Confusion matrix of the deployed model](figures/operator_confusion.png)", "",
          "![Random Forest feature importance](figures/operator_importance.png)", ""]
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
    cm = np.array(res["cv"][res["deployed"]["kind"]]["confusion"])
    fig, ax = plt.subplots(figsize=(4.2, 3.6))
    ax.imshow(cm, cmap="Blues")
    for i in range(len(present)):
        for j in range(len(present)):
            ax.text(j, i, cm[i, j], ha="center", va="center", color="white" if cm[i, j] > cm.max() / 2 else "black")
    ax.set_xticks(range(len(present)), present)
    ax.set_yticks(range(len(present)), present)
    ax.set_xlabel("predicted")
    ax.set_ylabel("true")
    ax.set_title(f"{res['deployed']['kind']} (LOGO CV)")
    fig.tight_layout()
    fig.savefig(os.path.join(figdir, "operator_confusion.png"), dpi=150)
    plt.close(fig)

    order = np.argsort(imp)
    fig, ax = plt.subplots(figsize=(5.5, 5))
    ax.barh([FEATURE_NAMES[i] for i in order], [imp[i] for i in order], color="#2a78d6")
    ax.set_xlabel("mean decrease in impurity")
    ax.set_title("Random Forest feature importance")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(os.path.join(figdir, "operator_importance.png"), dpi=150)
    plt.close(fig)


# ---------------------------------------------------------------- main

def run(rows, out_path, docs_dir=DOCS, fixture_path=FIXTURE):
    X = np.array([r["x"] for r in rows], dtype=float)
    y = np.array([r["label"] for r in rows])
    groups = [r["group"] for r in rows]
    gens = [r["generator"] for r in rows]
    present = [c for c in CLASSES if c in set(y)]
    models = make_models()

    cv, oof = compare(X, y, groups, present, models)
    cv_ns, _ = compare(X, y, groups, present, models, drop=SHORTCUT_FEATURES)
    cv_shape, _ = compare(X, y, groups, present, models, drop=SHAPE_FEATURES)
    held = held_out_generators(X, y, gens, models)

    kind = max(DEPLOYABLE, key=lambda n: cv[n]["f1_macro"])
    fit, cal = calibration_split(list(y), groups)
    est = models[kind]().fit(X[fit], y[fit])
    model = export_model(est)
    scores = [1 - proba_from_export(model, list(X[i]))[CLASSES.index(y[i])] for i in cal]
    qhat = conformal_qhat(scores)
    q_class = mondrian_qhat(scores, [y[i] for i in cal], classes=present)
    coverage = coverage_study([list(p) for p in oof[kind]], list(y), groups, classes=present)
    under = [c for c in present if (coverage["marginal"]["coverage"][c] or 0) < 1 - ALPHA - 0.05]
    mode = "mondrian" if under else "marginal"
    reason = (f"marginal under-covers {', '.join(under)}" if under else "marginal covers every class present")

    per_class = {c: int((y == c).sum()) for c in CLASSES}
    owner_pty = sum(1 for r in rows if r["label"] == "owner" and r["mode"] == "pty")
    out = {"version": 1, "classes": list(CLASSES), "features": list(FEATURE_NAMES), "model": model,
           "qhat": qhat_json(qhat), "qhat_per_class": qhat_json(q_class), "conformal_mode": mode, "alpha": ALPHA,
           "trained_on": {"n": len(fit), "per_class": {c: int((y[fit] == c).sum()) for c in CLASSES}}}
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(_clean(out), f)

    # parity fixture for the victim (Task 8): saved model + sklearn's own answers on 20 real rows
    pick = random.Random(SEED).sample(range(len(rows)), min(20, len(rows)))
    want = _proba_in_classes(est, X[pick])
    fixture = dict(_clean(out), expected=[{"x": list(map(float, X[i])), "p": list(map(float, want[k]))}
                                          for k, i in enumerate(pick)])
    os.makedirs(os.path.dirname(fixture_path), exist_ok=True)
    with open(fixture_path, "w", encoding="utf-8") as f:
        json.dump(fixture, f)

    res = {"n": len(rows), "n_groups": len(set(groups)), "per_class": per_class, "present": present,
           "owner_pty": owner_pty, "features": list(FEATURE_NAMES), "hyperparameters": HYPERPARAMS,
           "cv": cv, "cv_no_shortcut": cv_ns, "cv_no_shape": cv_shape, "held_out": held, "coverage": coverage,
           "deployed": {"kind": kind, "n_fit": len(fit), "n_cal": len(cal), "qhat": qhat_json(qhat),
                        "qhat_per_class": qhat_json(q_class), "not_modelled": [c for c in CLASSES if c not in present], "conformal_mode": mode, "conformal_reason": reason}}
    res = _clean(res)
    with open(os.path.join(docs_dir, "operator-results.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1)
    with open(os.path.join(docs_dir, "operator-results.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write(render(res))
    rf = models["random_forest"]().fit(X, y)
    plot(res, list(rf.feature_importances_), os.path.join(docs_dir, "figures"))
    return res


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    p.add_argument("--sessions", default=DEFAULT_SESSIONS)
    p.add_argument("--ledger", action="append", default=None, help="ledger JSONL (repeatable; default attacker/ledger*.jsonl)")
    p.add_argument("--out", default=DEFAULT_OUT)
    a = p.parse_args(argv)
    rows = load_dataset(a.sessions, a.ledger or sorted(glob.glob(DEFAULT_LEDGERS)), load_catalog())
    if len({r["label"] for r in rows}) < 2:
        sys.exit("need at least two classes with sessions")
    res = run(rows, a.out)
    d = res["deployed"]
    print(f"{res['n']} sessions; deployed {d['kind']} macro-F1 {res['cv'][d['kind']]['f1_macro']:.3f}; "
          f"qhat {d['qhat']} ({d['conformal_mode']}); wrote {a.out} and docs/operator-results.md")


if __name__ == "__main__":
    main()
