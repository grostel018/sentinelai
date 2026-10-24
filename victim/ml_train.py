#!/usr/bin/env python3
"""
ml_train.py — build the labelled dataset and train the two-stage ML (detector + decider). Run on the desktop:

    python3 victim/ml_train.py

Dataset = real captured logs (victim/logs/*.log) + reproducible synthetic variations
(synth.py). Two stages, saved together in victim/model/sentinel_iforest.joblib:

  1. Isolation Forest (detector) trained on BENIGN vectors only, as anomaly detection expects.
  2. Random Forest (decider) trained on LABELLED benign + attack vectors from the same seed.
     Its block threshold is calibrated on a DIFFERENT seed (validation): validation benign
     traffic is replayed through the live detector, and the threshold is the highest P(attack)
     any of its alerts got, plus a margin — i.e. measured exactly where the decision is made. Test seeds (evaluate.py, ai_impact.py)
     are never used here.
"""

import argparse
import glob
import os

import ml
import synth
from features import group_by_ip, training_vectors
from ml_detector import MLDetector
from parser import parse_line

HERE = os.path.dirname(os.path.abspath(__file__))
LOGS = os.path.join(HERE, "logs")
MODEL_PATH = os.path.join(HERE, "model", "sentinel_iforest.joblib")

# How each real capture is labelled as a whole (per-IP groups inherit it).
REAL_LABELS = {
    "benign-03.log": 0,
    "ssh-bruteforce-01.log": 1,
    "recon-01.log": 1,
    "ssh-invalid-user-01.log": 1,
}


def real_groups():
    out = []
    for name, label in REAL_LABELS.items():
        path = os.path.join(LOGS, name)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as f:
            events = [e for e in map(parse_line, f.read().splitlines()) if e]
        for ip, evs in group_by_ip(events):
            out.append((evs, label))
    return out


VALIDATION_SEED = 2


def build_dataset(seed=1, skip=()):
    """Labelled vectors (both views of each group, as the live detector sees them)."""
    groups, labels, _ = synth.evaluation_dataset(seed=seed, skip=skip)
    data = list(zip(groups, labels)) + real_groups()
    benign = [(v, 0) for v in training_vectors([evs for evs, lbl in data if lbl == 0])]
    attack = [(v, 1) for v in training_vectors([evs for evs, lbl in data if lbl == 1], min_ssh=3)]
    return benign + attack


def train_full(seed=1, percentile=95, validation_seed=VALIDATION_SEED):
    data = build_dataset(seed)                                   # decider: all labelled traffic
    benign = [vec for vec, lbl in build_dataset(seed, skip=synth.DECIDER_ONLY_BENIGN) if lbl == 0]
    attack = [vec for vec, lbl in data if lbl == 1]
    model = ml.train(benign, threshold_percentile=percentile,    # detector: normal traffic only
                     meta={"seed": seed, "percentile": percentile, "validation_seed": validation_seed,
                           "n_benign": len(benign), "n_attack": len(attack)})
    model.classifier = ml.train_classifier([v for v, _ in data], [l for _, l in data], seed=0)
    vgroups, vlabels, _ = synth.evaluation_dataset(seed=validation_seed)
    model.block_prob = ml.calibrate_block_prob(live_alert_probs(model, [g for g, l in zip(vgroups, vlabels) if l == 0]))
    return model, benign, attack


def live_alert_probs(model, groups):
    """P(attack) of every ml_anomaly the live detector raises on these groups."""
    probs = []
    for g in groups:
        det = MLDetector(model, {"escalate_prob": 2.0})   # no escalation while calibrating
        for e in sorted(g, key=lambda e: e.ts):
            probs += [i.attack_prob for i in det.feed(e)[0] if i.attack_prob is not None]
    return probs


def main(argv=None):
    ap = argparse.ArgumentParser(description="Train the SentinelAI anomaly scorer")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--percentile", type=float, default=95)
    ap.add_argument("--out", default=MODEL_PATH)
    args = ap.parse_args(argv)

    model, benign, attack = train_full(args.seed, args.percentile)
    print(f"[train] {len(benign)} benign vectors, {len(attack)} attack vectors")
    ml.save(model, args.out)
    print(f"[train] anomaly threshold={model.threshold:.4f}; AI block threshold P(attack)>={model.block_prob}")

    tp = sum(s >= model.threshold for s in model.score_vectors(attack)) if attack else 0
    fp = sum(s >= model.threshold for s in model.score_vectors(benign))
    print(f"[train] on training data: attack flagged {tp}/{len(attack)}, benign flagged {fp}/{len(benign)}")
    print(f"[train] saved {args.out}")


if __name__ == "__main__":
    main()
