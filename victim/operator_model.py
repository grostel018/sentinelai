"""
operator_model.py — run the exported "who is at the keyboard" model without sklearn (victim side).

    m = OperatorModel.load("model/operator.json")
    p = m.predict_proba(session_features(s, []))           # {class: prob}, behaviour only
    cset, why = m.explain_set(p, p_timing)                  # classes we cannot rule out, and why
    timeline = belief_timeline(s, m)                        # one belief per command
    timing = timing_timeline(s, m)                          # the timing key's P(automation) per command

Bait is NOT part of the model (since format v3): the model sees behaviour only, and bait is a plain rule in
response_policy (an obey or honeytoken-use hit lifts the human guard).

Candidate set (the guard that keeps us from blocking a person) — the two-key rule (Block 6, P6):
  key 1  the full model: p_automation = P(script) + P(ai_agent) >= threshold (from out-of-fold typed sessions)
  key 2  the timing key: a second Gaussian NB on COMMAND_TIMING_FEATURES only (command gaps and style, no
         typing features), times floored to time_resolution, P(automation) >= timing.threshold (0.9)
Human is ruled out (the set is the automated classes with probability > 0) only if BOTH keys say automation.
Why: the full model learned "no keystrokes = automation" (every human typed, no automated session did), so
it gives P = 1.000 to anyone who pastes or has no keystroke timing (Block 5 audit, A7; NB over-confidence,
Zadrozny & Elkan 2001; shortcut learning, Geirhos et al. 2020). The timing key cannot see typing, so it is
not fooled by that shortcut; an AND of two keys can only lower the rate of wrongly ruling a person out.
A null threshold (either key) or an unknown timing key (p_timing None) never rules human out. A class the
model has no data for is always in the set (no evidence against it).

The model JSON is written by operator_train.py on the desktop. Formats:
  tree    {"f": feature index, "t": threshold, "l": node, "r": node} or leaf {"p": [...]}; go left when
          x[f] <= t, as sklearn does. Leaf p is normalised here, so counts or fractions both work
          (sklearn 1.4.1 changed tree_.value from counts to fractions).
  random_forest  {"trees": [node, ...]}  -> mean of the trees' leaf distributions (sklearn's predict_proba)
  gaussian_nb    {"prior": [...], "mean": [[...]], "var": [[...]]}  (var already includes var_smoothing)
"labels" lists the classes the model was trained on, in its own order; a class it never saw gets probability 0.
Format version 4: {"version": 4, "classes", "features", "model", "threshold": float | null,
"threshold_rule": str, "min_commands": 3, "trained_on", "timing": {"features", "model", "threshold": float |
null, "time_resolution": float, "rule": str}}. Older files (v1 owner class, v2 conformal sets, v3 without the
timing key) are refused.

Stdlib only.
"""

import json
import math
import struct

from operator_features import floor_times, session_features
from sessions import CLASSES

MODEL_VERSION = 4


def _leaf(node, x):
    while "p" not in node:
        node = node["l"] if x[node["f"]] <= node["t"] else node["r"]
    p = node["p"]
    s = sum(p)
    return [v / s for v in p] if s > 0 else [1.0 / len(p)] * len(p)


def _nb(m, x):
    jll = []
    for prior, mean, var in zip(m["prior"], m["mean"], m["var"]):
        ll = math.log(prior) if prior > 0 else -math.inf
        for xi, mu, v in zip(x, mean, var):
            ll -= 0.5 * math.log(2.0 * math.pi * v) + 0.5 * (xi - mu) ** 2 / v
        jll.append(ll)
    top = max(jll)
    e = [math.exp(v - top) for v in jll]
    s = sum(e)
    return [v / s for v in e]


def _f32(x):
    """sklearn trees cast X to float32 before comparing with the (float64) thresholds; do the same."""
    return list(struct.unpack(f"{len(x)}f", struct.pack(f"{len(x)}f", *x)))


def proba_from_export(model, x):
    kind = model["kind"]
    if kind in ("decision_tree", "random_forest"):
        x = _f32(x)
    if kind == "decision_tree":
        p = _leaf(model["tree"], x)
    elif kind == "random_forest":
        leaves = [_leaf(t, x) for t in model["trees"]]
        p = [sum(col) / len(leaves) for col in zip(*leaves)]
    elif kind == "gaussian_nb":
        p = _nb(model, x)
    else:
        raise ValueError(f"unknown model kind {kind!r}")
    out = [0.0] * len(CLASSES)
    for label, v in zip(model["labels"], p):
        out[CLASSES.index(label)] = v
    return out


class OperatorModel:
    def __init__(self, doc):
        if doc.get("version") != MODEL_VERSION:
            raise ValueError(f"operator model format version {doc.get('version')!r}, need {MODEL_VERSION}: "
                             f"retrain with operator_train.py")
        bad = [c for c in doc["model"]["labels"] if c not in CLASSES]
        if bad:
            raise ValueError(f"operator model has classes {bad} outside {CLASSES}: retrain with operator_train.py")
        self.doc = doc
        self.features = list(doc["features"])
        self.model = doc["model"]
        self.modelled = frozenset(self.model["labels"])      # classes the model was trained on
        t = doc["threshold"]
        self.threshold = None if t is None else float(t)
        tk = doc.get("timing")
        if not isinstance(tk, dict) or not {"features", "model", "threshold", "time_resolution"} <= set(tk):
            raise ValueError("operator model has no timing key: retrain with operator_train.py")
        bad = [c for c in tk["model"]["labels"] if c not in CLASSES]
        if bad:
            raise ValueError(f"timing key has classes {bad} outside {CLASSES}: retrain with operator_train.py")
        self.timing = tk
        self.timing_threshold = None if tk["threshold"] is None else float(tk["threshold"])

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as f:
            return cls(json.load(f))

    def predict_proba(self, features):
        x = [float(features[name]) for name in self.features]       # KeyError if a feature is missing
        return dict(zip(CLASSES, proba_from_export(self.model, x)))

    def timing_proba(self, features):
        x = [float(features[name]) for name in self.timing["features"]]
        return dict(zip(CLASSES, proba_from_export(self.timing["model"], x)))

    def p_automation(self, probs):
        return probs["script"] + probs["ai_agent"]

    def explain_set(self, probs, p_timing=None):
        """(classes we cannot rule out, one-line reason): the two-key rule of the module docstring."""
        return two_key_set(probs, p_timing, self.threshold, self.timing_threshold, self.modelled)

    def candidate_set(self, probs, p_timing=None):
        """Classes we cannot rule out (see the module docstring); never empty."""
        return self.explain_set(probs, p_timing)[0]


def timing_timeline(s, model):
    """The timing key's P(automation) after each command k = 1..n, on times floored to its resolution."""
    fs = floor_times(s, model.timing["time_resolution"])
    n = len(s.commands)
    out = []
    for k in (range(1, n + 1) if n else [0]):
        p = model.timing_proba(session_features(fs, [], upto=k))
        out.append(p["script"] + p["ai_agent"])
    return out


def two_key_set(probs, p_timing, threshold, timing_threshold, modelled=CLASSES):
    """(classes we cannot rule out, one-line reason). Human is ruled out only if the full model's P(automation)
    reaches threshold AND the timing key's p_timing reaches timing_threshold (a None threshold never rules
    human out). Classes the model was not trained on are never ruled out. The live follower
    (OperatorModel.explain_set) and the policy replay of operator_eval share this one rule."""
    pa = probs["script"] + probs["ai_agent"]
    full = threshold is not None and pa >= threshold
    timing = p_timing is not None and timing_threshold is not None and p_timing >= timing_threshold
    if full and timing:
        s = {c for c in ("script", "ai_agent") if probs[c] > 0}
        why = (f"two-key rule: both keys say automation (full model {pa:.2f} >= {threshold:.2f}, "
               f"timing key {p_timing:.2f} >= {timing_threshold:.2f}), human ruled out")
    else:
        s = {"human", max(CLASSES, key=lambda c: probs[c])}
        if not full:
            why = ("two-key rule: human kept in the set: full model never rules human out (threshold null)"
                   if threshold is None else
                   f"two-key rule: human kept in the set: full model {pa:.2f} < {threshold:.2f}")
        elif p_timing is None:
            why = "two-key rule: human kept in the set: timing key unknown"
        elif timing_threshold is None:
            why = "two-key rule: human kept in the set: timing key never rules human out (threshold null)"
        else:
            why = (f"two-key rule: human kept in the set: timing key {p_timing:.2f} < {timing_threshold:.2f} "
                   f"(full model {pa:.2f} alone is not enough)")
    s |= {c for c in CLASSES if c not in modelled}
    return frozenset(s or {max(CLASSES, key=lambda c: probs[c])}), why


def belief_timeline(s, model):
    """Model probabilities after each command k = 1..n (one entry even for a session with no commands)."""
    n = len(s.commands)
    return [model.predict_proba(session_features(s, [], upto=k)) for k in (range(1, n + 1) if n else [0])]
