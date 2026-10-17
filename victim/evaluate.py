#!/usr/bin/env python3
"""
evaluate.py — compare detection approaches on a HELD-OUT labelled dataset. Run on the desktop:

    python3 victim/evaluate.py

Approaches compared per source-IP group:
  rules  — the production rule detector fires at least one incident
  ml     — the Isolation Forest flags the group as anomalous
  fused  — rules OR ml (the prototype's combined verdict)

The test set uses a different synthetic seed from training, so the model is judged on data
it has not seen. Writes docs/evaluation.md (the report's metrics table) and prints it.
"""

import argparse
import os

import ml
import synth
from detector import Detector
from features import extract

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_MODEL = os.path.join(HERE, "model", "sentinel_iforest.joblib")
OUT = os.path.join(HERE, "..", "docs", "evaluation.md")


def rules_flags(group, cfg):
    d = Detector(cfg)
    return any(d.feed(e) for e in sorted(group, key=lambda e: e.ts))


def metrics(y_true, y_pred):
    tp = sum(t and p for t, p in zip(y_true, y_pred))
    fp = sum((not t) and p for t, p in zip(y_true, y_pred))
    fn = sum(t and (not p) for t, p in zip(y_true, y_pred))
    tn = sum((not t) and (not p) for t, p in zip(y_true, y_pred))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": precision, "recall": recall, "fpr": fpr, "f1": f1,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def row(name, m):
    return (f"| {name:<6} | {m['precision']:.2f} | {m['recall']:.2f} | {m['fpr']:.2f} | "
            f"{m['f1']:.2f} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} |")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Evaluate rules vs ML vs fused")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--seed", type=int, default=2, help="test seed (must differ from training)")
    args = ap.parse_args(argv)

    model = ml.load(args.model)
    if model is None:
        raise SystemExit(f"no usable model at {args.model} (train first; sklearn required)")

    groups, labels = synth.labelled_dataset(seed=args.seed)
    cfg = {}   # detector defaults
    y_true = labels
    rules = [rules_flags(g, cfg) for g in groups]
    scores = model.score_vectors([extract(g) for g in groups])
    ml_pred = [s >= model.threshold for s in scores]
    fused = [r or m for r, m in zip(rules, ml_pred)]

    results = {"rules": metrics(y_true, rules), "ml": metrics(y_true, ml_pred),
               "fused": metrics(y_true, fused)}

    lines = [
        "# SentinelAI — Detection evaluation",
        "",
        f"Held-out synthetic dataset (seed {args.seed}, not used in training): "
        f"{sum(y_true)} attack groups, {len(y_true) - sum(y_true)} benign groups. "
        "Each group is one source IP's activity in a time window.",
        "",
        "| model  | precision | recall | FPR | F1 | TP | FP | FN | TN |",
        "|--------|-----------|--------|-----|----|----|----|----|----|",
        row("rules", results["rules"]),
        row("ml", results["ml"]),
        row("fused", results["fused"]),
        "",
        "- **rules**: the production rule detector (thresholds in config.toml).",
        "- **ml**: Isolation Forest on per-IP features, trained on benign traffic only.",
        "- **fused**: rules OR ml — the prototype's combined verdict. ML is advisory; "
        "a block is still triggered by rules only (see ADR-002).",
        "",
        "Reproduce: `python3 victim/ml_train.py && python3 victim/evaluate.py`.",
    ]
    report = "\n".join(lines) + "\n"
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(report)
    print(report)
    print(f"[evaluate] wrote {OUT}")


if __name__ == "__main__":
    main()
