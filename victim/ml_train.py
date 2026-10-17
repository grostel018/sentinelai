#!/usr/bin/env python3
"""
ml_train.py — build the labelled dataset and train the anomaly scorer. Run on the desktop:

    python3 victim/ml_train.py

Dataset = real captured logs (victim/logs/*.log) + reproducible synthetic variations
(synth.py). The model trains on BENIGN groups only, as anomaly detection expects. Saves
victim/model/sentinel_iforest.joblib and prints a short summary.
"""

import argparse
import glob
import os

import ml
import synth
from features import extract, group_by_ip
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


def build_dataset(seed=1):
    groups, labels = synth.labelled_dataset(seed=seed)
    data = list(zip(groups, labels)) + real_groups()
    return [(extract(evs), lbl) for evs, lbl in data]


def main(argv=None):
    ap = argparse.ArgumentParser(description="Train the SentinelAI anomaly scorer")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--percentile", type=float, default=95)
    ap.add_argument("--out", default=MODEL_PATH)
    args = ap.parse_args(argv)

    data = build_dataset(args.seed)
    benign = [vec for vec, lbl in data if lbl == 0]
    attack = [vec for vec, lbl in data if lbl == 1]
    print(f"[train] {len(benign)} benign groups, {len(attack)} attack groups")

    model = ml.train(benign, threshold_percentile=args.percentile,
                     meta={"seed": args.seed, "percentile": args.percentile,
                           "n_benign": len(benign), "n_attack": len(attack)})
    ml.save(model, args.out)
    print(f"[train] threshold={model.threshold:.4f}")

    tp = sum(s >= model.threshold for s in model.score_vectors(attack)) if attack else 0
    fp = sum(s >= model.threshold for s in model.score_vectors(benign))
    print(f"[train] on training data: attack flagged {tp}/{len(attack)}, benign flagged {fp}/{len(benign)}")
    print(f"[train] saved {args.out}")


if __name__ == "__main__":
    main()
