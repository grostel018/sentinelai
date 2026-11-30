"""
operator_model.py — run the exported "who is at the keyboard" model without sklearn (victim side).

    p = proba_from_export(model_json["model"], vector(features))   # 4 floats in CLASSES order

The model JSON is written by operator_train.py on the desktop. Formats:
  tree    {"f": feature index, "t": threshold, "l": node, "r": node} or leaf {"p": [...]}; go left when
          x[f] <= t, as sklearn does. Leaf p is normalised here, so counts or fractions both work
          (sklearn 1.4.1 changed tree_.value from counts to fractions).
  random_forest  {"trees": [node, ...]}  -> mean of the trees' leaf distributions (sklearn's predict_proba)
  gaussian_nb    {"prior": [...], "mean": [[...]], "var": [[...]]}  (var already includes var_smoothing)
"labels" lists the classes the model was trained on, in its own order; a class it never saw gets 0.

Task 8 adds the OperatorModel class, conformal sets and the belief timeline. Stdlib only.
"""

import math
import struct

from sessions import CLASSES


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
