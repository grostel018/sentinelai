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
from features import extract, group_by_ip
from parser import parse_line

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


def scenario(model, groups, labels):
    rules = [rules_flags(g, {}) for g in groups]
    ml_pred = [s >= model.threshold for s in model.score_vectors([extract(g) for g in groups])]
    fused = [r or m for r, m in zip(rules, ml_pred)]
    return {"rules": metrics(labels, rules), "ml": metrics(labels, ml_pred),
            "fused": metrics(labels, fused)}


def table(title, note, results):
    out = [f"## {title}", "", note, "",
           "| model  | precision | recall | FPR | F1 | TP | FP | FN | TN |",
           "|--------|-----------|--------|-----|----|----|----|----|----|",
           row("rules", results["rules"]), row("ml", results["ml"]), row("fused", results["fused"]), ""]
    return out


def real_capture_groups():
    """Real slow-attack capture, if present: victim/logs/slow-attack-real-01.log (label 1)."""
    path = os.path.join(HERE, "logs", "slow-attack-real-01.log")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        events = [e for e in map(parse_line, f.read().splitlines()) if e]
    return [evs for _, evs in group_by_ip(events) if evs]


def main(argv=None):
    ap = argparse.ArgumentParser(description="Evaluate rules vs ML vs fused")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    args = ap.parse_args(argv)

    model = ml.load(args.model)
    if model is None:
        raise SystemExit(f"no usable model at {args.model} (train first; sklearn required)")

    normal_g, normal_y = synth.labelled_dataset(seed=2)          # held out from training (seed 1)
    stealth_g, stealth_y = synth.stealth_dataset(seed=4)

    lines = ["# SentinelAI — Detection evaluation", "",
             "Each group is one source IP's activity in a time window. Attacks are label 1, benign 0. "
             "ML is advisory: a block is decided by rules alone (ADR-002); the `fused` column is rules OR ml.",
             "",
             "- **rules**: the production rule detector (thresholds in `config.toml`).",
             "- **ml**: Isolation Forest on per-IP features, trained on benign traffic only.",
             "- **fused**: rules OR ml.",
             ""]

    lines += table("Scenario A — normal attacks (bursts, enumeration, web recon)",
                   f"Held-out synthetic set (seed 2): {sum(normal_y)} attack, {len(normal_y)-sum(normal_y)} benign. "
                   "These bursts are exactly what the rules target, so rules do very well and ML adds little.",
                   scenario(model, normal_g, normal_y))

    stealth_res = scenario(model, stealth_g, stealth_y)
    lines += table("Scenario B — stealth: low-and-slow brute force (under the rule thresholds)",
                   f"Synthetic set (seed 4): {sum(stealth_y)} slow-attack, {len(stealth_y)-sum(stealth_y)} benign. "
                   "Failures are spaced so no rule window ever fills. This is the case rules miss and ML is meant to catch.",
                   stealth_res)

    real = real_capture_groups()
    real_note = ""
    if real:
        rules_hit = sum(rules_flags(g, {}) for g in real)
        ml_hit = sum(s >= model.threshold for s in model.score_vectors([extract(g) for g in real]))
        lines += ["## Scenario C — real capture (not synthetic)", "",
                  f"A real throttled run captured on the victim's own `/var/log/auth.log` "
                  f"(`slow-attack-real-01.log`): invalid-user attempts ~22 s apart from one IP, split into "
                  f"{len(real)} windows. Rules flagged {rules_hit}/{len(real)}; ML flagged {ml_hit}/{len(real)}.", "",
                  "Here the 22 s spacing still fit the enumeration rule (3 in 60 s), so the rules caught it and the "
                  "ML did not — the reverse of Scenario B. This is honest and useful: on short invalid-user bursts "
                  "the rules are stronger, and on slow failed-password guessing the ML is stronger. They are "
                  "complementary, which is the real argument for running both.", ""]
        real_note = (f" On the real capture, rules caught {rules_hit}/{len(real)} and ML {ml_hit}/{len(real)} — "
                     "the opposite balance, because that run was short-interval enumeration, not slow brute force.")

    verdict = ("**Reading it:** on normal bursts rules alone are enough. On slow brute force the rules' recall "
               f"collapses to {stealth_res['rules']['recall']:.2f} while ML holds at {stealth_res['ml']['recall']:.2f}, "
               "so the two cover different attacks and fusing them covers both." + real_note)
    lines += [verdict, "", "Reproduce: `python3 victim/ml_train.py && python3 victim/evaluate.py`. "
              "The real capture file is committed; the synthetic sets are regenerated from `synth.py`."]

    report = "\n".join(lines) + "\n"
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(report)
    print(report)
    print(f"[evaluate] wrote {OUT}")


if __name__ == "__main__":
    main()
