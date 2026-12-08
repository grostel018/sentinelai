"""
operator_model.py — run the exported "who is at the keyboard" model without sklearn (victim side).

    m = OperatorModel.load("model/operator.json")
    p = m.predict_proba(session_features(s, []))           # {class: prob}, behaviour only
    cset = m.candidate_set(p)                               # classes we cannot rule out
    timeline = belief_timeline(s, m)                        # one belief per command

Bait is NOT part of the model (format v3): the model sees behaviour only, and bait is a plain rule in
response_policy (an obey or honeytoken-use hit lifts the human guard).

Candidate set (the guard that keeps us from blocking a person): p_automation = P(script) + P(ai_agent).
If the file has a threshold and p_automation >= threshold, the set is the automated classes with
probability > 0 (human is ruled out); otherwise it is {human, the top class}. threshold null means the
model never rules human out. A class the model has no data for is always in the set (no evidence
against it). The threshold is written by operator_train.py from out-of-fold typed sessions.

The model JSON is written by operator_train.py on the desktop. Formats:
  tree    {"f": feature index, "t": threshold, "l": node, "r": node} or leaf {"p": [...]}; go left when
          x[f] <= t, as sklearn does. Leaf p is normalised here, so counts or fractions both work
          (sklearn 1.4.1 changed tree_.value from counts to fractions).
  random_forest  {"trees": [node, ...]}  -> mean of the trees' leaf distributions (sklearn's predict_proba)
  gaussian_nb    {"prior": [...], "mean": [[...]], "var": [[...]]}  (var already includes var_smoothing)
"labels" lists the classes the model was trained on, in its own order; a class it never saw gets probability 0.
Format version 3: {"version": 3, "classes", "features", "model", "threshold": float | null,
"threshold_rule": str, "min_commands": 3, "trained_on"}. Older files (v1 with the owner class, v2 with
conformal sets) are refused.

Stdlib only.
"""

import json
import math
import struct

from operator_features import session_features
from sessions import CLASSES

MODEL_VERSION = 3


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

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as f:
            return cls(json.load(f))

    def predict_proba(self, features):
        x = [float(features[name]) for name in self.features]       # KeyError if a feature is missing
        return dict(zip(CLASSES, proba_from_export(self.model, x)))

    def p_automation(self, probs):
        return probs["script"] + probs["ai_agent"]

    def candidate_set(self, probs):
        """Classes we cannot rule out (see the module docstring); never empty."""
        if self.threshold is not None and self.p_automation(probs) >= self.threshold:
            s = {c for c in ("script", "ai_agent") if probs[c] > 0}
        else:
            s = {"human", max(CLASSES, key=lambda c: probs[c])}
        s |= {c for c in CLASSES if c not in self.modelled}
        return frozenset(s or {max(CLASSES, key=lambda c: probs[c])})


def belief_timeline(s, model):
    """Model probabilities after each command k = 1..n (one entry even for a session with no commands)."""
    n = len(s.commands)
    return [model.predict_proba(session_features(s, [], upto=k)) for k in (range(1, n + 1) if n else [0])]
