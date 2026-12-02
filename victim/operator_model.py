"""
operator_model.py — run the exported "who is at the keyboard" model without sklearn (victim side).

    m = OperatorModel.load("model/operator.json")
    p = m.predict_proba(session_features(s, []))           # {class: prob}, behaviour only
    cset = m.conformal_set(p)                               # classes we cannot rule out (alpha = 0.1)
    timeline = belief_timeline(s, hits, m, bait_lr)         # one belief per command, bait included

Bait evidence is counted ONCE: the model never sees it (bait columns are 0 in training and here), and
belief_timeline multiplies the model's probabilities by the bait likelihood ratios from config.toml
[operator.bait_lr] (Bayes' rule; valid because bait response and command behaviour are treated as
independent given the class). Repeated hits of one bait are one piece of evidence. The conformal set is
taken from the model probabilities, the calibrated quantity, not from the belief after bait.

The model JSON is written by operator_train.py on the desktop. Formats:
  tree    {"f": feature index, "t": threshold, "l": node, "r": node} or leaf {"p": [...]}; go left when
          x[f] <= t, as sklearn does. Leaf p is normalised here, so counts or fractions both work
          (sklearn 1.4.1 changed tree_.value from counts to fractions).
  random_forest  {"trees": [node, ...]}  -> mean of the trees' leaf distributions (sklearn's predict_proba)
  gaussian_nb    {"prior": [...], "mean": [[...]], "var": [[...]]}  (var already includes var_smoothing)
"labels" lists the classes the model was trained on, in its own order; a class it never saw gets probability 0
but is never ruled out: conformal_set always contains it (no data, no evidence against it).
Format version 2 (Block 3: script / human / ai_agent). A version-1 file (with the old owner class) is refused.

Stdlib only.
"""

import json
import math
import struct

from operator_features import session_features
from sessions import CLASSES

MODEL_VERSION = 2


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
        self.mode = doc.get("conformal_mode", "marginal")
        self.qhat = float(doc["qhat"])
        self.qhat_per_class = {c: float(v) for c, v in (doc.get("qhat_per_class") or {}).items()}

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as f:
            return cls(json.load(f))

    def predict_proba(self, features):
        x = [float(features[name]) for name in self.features]       # KeyError if a feature is missing
        return dict(zip(CLASSES, proba_from_export(self.model, x)))

    def conformal_set(self, probs):
        """{c : 1 - p_c <= qhat_c} over the modelled classes, plus every class the model has no data for (it cannot
        be ruled out); never empty (falls back to the top class)."""
        if self.mode == "mondrian":
            s = {c for c, q in self.qhat_per_class.items() if c in self.modelled and 1 - probs[c] <= q}
        else:
            s = {c for c in self.modelled if 1 - probs[c] <= self.qhat}
        s |= {c for c in CLASSES if c not in self.modelled}
        return frozenset(s or {max(CLASSES, key=lambda c: probs[c])})


def load_bait_lr(cfg):
    """config dict -> {kind: {class: likelihood ratio}}; a class left out of a kind gets 1.0."""
    raw = cfg.get("operator", {}).get("bait_lr", {})
    return {kind: {c: float(v.get(c, 1.0)) for c in CLASSES} for kind, v in raw.items()}


def _apply_lr(p, kinds, bait_lr):
    post = dict(p)
    for kind in kinds:
        lr = bait_lr.get(kind, {})
        post = {c: post[c] * lr.get(c, 1.0) for c in CLASSES}
    total = sum(post.values())
    return {c: v / total for c, v in post.items()} if total > 0 else dict(p)


def belief_timeline(s, hits, model, bait_lr):
    """Belief after each command k = 1..n (one entry even for a session with no commands).
    Step k uses the first k commands and the hits seen in them (a hit without a command index, such as a
    honey-account login, counts from the start)."""
    n = len(s.commands)
    out = []
    for k in range(1, n + 1) if n else [0]:
        p = model.predict_proba(session_features(s, [], upto=k))
        seen = {(h.bait_id, h.kind) for h in hits if h.command_index is None or h.command_index < k}
        out.append(_apply_lr(p, sorted(kind for _, kind in seen), bait_lr))
    return out
