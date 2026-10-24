#!/usr/bin/env python3
"""
evaluate.py — rigorous comparison of detection approaches. Run on the desktop (needs sklearn
and matplotlib):

    python3 victim/evaluate.py

Methodology
-----------
* Train / test split: the ML model is trained on BENIGN feature vectors from seed 1 only
  (threshold = 95th percentile of training-benign anomaly scores). It is tested on data from
  DIFFERENT seeds (10-14) it never saw. No attack data is used in training.
* Four approaches compared per source-IP group:
    baseline  a naive fixed threshold (>=5 failed SSH logins, no time window, no other signal)
    rules     the production rule detector (windows + enumeration + recon + correlation)
    ml        the Isolation Forest anomaly scorer (the detection stage; see ai_impact.py for decisions)
    fused     rules OR ml
* Metrics: precision, recall, false-positive rate, F1 — reported as mean +/- std over 5 test
  seeds. Plus ROC AUC and PR average-precision for the ML scorer, per-attack-type recall, and
  detection delay (events until first detection).

Writes docs/evaluation.md and the curve images in docs/eval/.
"""

import os
import statistics

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score, roc_curve

import ml
import synth
from detector import Detector
from events import SSH_AUTH_FAIL
from features import extract, training_vectors
from ml_detector import MLDetector

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "docs", "evaluation.md")
IMG_DIR = os.path.join(HERE, "..", "docs", "eval")
TRAIN_SEED = 1
TEST_SEEDS = [10, 11, 12, 13, 14]


def rules_flags(group):
    d = Detector()
    return any(d.feed(e) for e in sorted(group, key=lambda e: e.ts))


def baseline_flags(group):
    # Naive: flag an IP that produced >=5 failed SSH logins, ignoring time and every other signal.
    return sum(e.event_type == SSH_AUTH_FAIL for e in group) >= 5


def detect_delay(group, detector_factory):
    """Feed a group event-by-event; return the 1-based event index at first detection, or None."""
    det = detector_factory()
    for i, e in enumerate(sorted(group, key=lambda e: e.ts), 1):
        incs = det.feed(e)
        incs = incs[0] if isinstance(incs, tuple) else incs   # MLDetector returns (incidents, score)
        if incs:
            return i
    return None


def metrics(y_true, y_pred):
    tp = sum(t and p for t, p in zip(y_true, y_pred))
    fp = sum((not t) and p for t, p in zip(y_true, y_pred))
    fn = sum(t and (not p) for t, p in zip(y_true, y_pred))
    tn = sum((not t) and (not p) for t, p in zip(y_true, y_pred))
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return {"precision": p, "recall": r, "fpr": fpr, "f1": f1}


def ms(values):
    m = statistics.mean(values)
    s = statistics.stdev(values) if len(values) > 1 else 0.0
    return f"{m:.2f} ± {s:.2f}"


def main():
    os.makedirs(IMG_DIR, exist_ok=True)

    # ---- train on benign only, seed 1 ----
    # the detector learns normal traffic minus the decider-only patterns (see synth.DECIDER_ONLY_BENIGN)
    tr_groups, tr_labels, _ = synth.evaluation_dataset(seed=TRAIN_SEED, skip=synth.DECIDER_ONLY_BENIGN)
    benign = training_vectors([g for g, l in zip(tr_groups, tr_labels) if l == 0])
    model = ml.train(benign, threshold_percentile=95)

    # ---- test over held-out seeds ----
    per_seed = {k: {"baseline": [], "rules": [], "ml": [], "fused": []} for k in ("precision", "recall", "fpr", "f1")}
    all_scores, all_labels = [], []
    type_total, type_hit = {}, {"rules": {}, "ml": {}, "fused": {}}
    delay = {"rules": {}, "ml": {}}

    for seed in TEST_SEEDS:
        groups, labels, types = synth.evaluation_dataset(seed=seed)
        rules = [rules_flags(g) for g in groups]
        base = [baseline_flags(g) for g in groups]
        scores = model.score_vectors([extract(g) for g in groups])
        mlp = [s >= model.threshold for s in scores]
        fused = [r or m for r, m in zip(rules, mlp)]

        for name, pred in (("baseline", base), ("rules", rules), ("ml", mlp), ("fused", fused)):
            m = metrics(labels, pred)
            for k in per_seed:
                per_seed[k][name].append(m[k])

        all_scores += scores
        all_labels += labels

        for t, lab, r, m, f in zip(types, labels, rules, mlp, fused):
            if not lab:
                continue
            type_total[t] = type_total.get(t, 0) + 1
            type_hit["rules"][t] = type_hit["rules"].get(t, 0) + int(r)
            type_hit["ml"][t] = type_hit["ml"].get(t, 0) + int(m)
            type_hit["fused"][t] = type_hit["fused"].get(t, 0) + int(f)

        if seed == TEST_SEEDS[0]:   # detection delay on one seed (representative)
            for g, lab, t in zip(groups, labels, types):
                if not lab:
                    continue
                dr = detect_delay(g, lambda: Detector())
                dm = detect_delay(g, lambda: MLDetector(model))
                delay["rules"].setdefault(t, []).append(dr)
                delay["ml"].setdefault(t, []).append(dm)

    # ---- ROC / PR curves + scores ----
    auc = roc_auc_score(all_labels, all_scores)
    ap = average_precision_score(all_labels, all_scores)
    fpr_c, tpr_c, _ = roc_curve(all_labels, all_scores)
    prec_c, rec_c, _ = precision_recall_curve(all_labels, all_scores)

    plt.style.use("dark_background")
    for fname, (x, y, xl, yl, title, diag) in {
        "roc.png": (fpr_c, tpr_c, "False positive rate", "True positive rate", f"ROC curve (AUC = {auc:.3f})", True),
        "pr.png": (rec_c, prec_c, "Recall", "Precision", f"Precision-Recall (AP = {ap:.3f})", False),
    }.items():
        fig, ax = plt.subplots(figsize=(4.4, 4), dpi=130)
        ax.plot(x, y, color="#58a6ff", lw=2)
        if diag:
            ax.plot([0, 1], [0, 1], color="#6e7681", lw=1, ls="--")
        ax.set_xlabel(xl); ax.set_ylabel(yl); ax.set_title(title, fontsize=11)
        ax.set_xlim(0, 1); ax.set_ylim(0, 1.02)
        fig.patch.set_facecolor("#0d1117"); ax.set_facecolor("#0d1117")
        ax.grid(alpha=.15); fig.tight_layout()
        fig.savefig(os.path.join(IMG_DIR, fname), facecolor="#0d1117"); plt.close(fig)

    # ---- write report ----
    def metric_rows():
        order = ["baseline", "rules", "ml", "fused"]
        return "\n".join(
            f"| {n:<8} | {ms(per_seed['precision'][n])} | {ms(per_seed['recall'][n])} | "
            f"{ms(per_seed['fpr'][n])} | {ms(per_seed['f1'][n])} |" for n in order)

    def type_rows():
        lines = []
        for t in sorted(type_total):
            tot = type_total[t]
            lines.append(f"| {t} | {tot} | {type_hit['rules'][t]/tot:.2f} | {type_hit['ml'][t]/tot:.2f} | "
                         f"{type_hit['fused'][t]/tot:.2f} |")
        return "\n".join(lines)

    def delay_rows():
        lines = []
        for t in sorted(delay["rules"]):
            def avg(xs):
                hit = [x for x in xs if x is not None]
                return f"{statistics.mean(hit):.1f}" if hit else "—"
            dr = f"{avg(delay['rules'][t])} ({sum(x is not None for x in delay['rules'][t])}/{len(delay['rules'][t])})"
            dm = f"{avg(delay['ml'][t])} ({sum(x is not None for x in delay['ml'][t])}/{len(delay['ml'][t])})"
            lines.append(f"| {t} | {dr} | {dm} |")
        return "\n".join(lines)

    n_attack = sum(type_total.values())
    report = f"""# SentinelAI — Detection evaluation

*Generated by `victim/evaluate.py`. Each source-IP group is one IP's activity in a window; attack = label 1, benign = 0.*

## Methodology

- **Train/test split.** The ML model is trained on **benign feature vectors from seed {TRAIN_SEED} only** (its decision threshold is the 95th percentile of training-benign anomaly scores). It is evaluated on data from **different seeds ({', '.join(map(str, TEST_SEEDS))})** it never saw. No attack data is used in training — this is unsupervised anomaly detection.
- **Approaches.** `baseline` = a naive fixed threshold (≥5 failed SSH logins, no time window, no other signal); `rules` = the production rule detector (time windows + enumeration + recon + correlation); `ml` = the Isolation Forest anomaly scorer (the detection stage; decisions are measured in `ai-impact.md`); `fused` = rules OR ml.
- **Dataset.** 6 attack types (fast / slow / very-slow / stealth brute force, user enumeration, credential stuffing, web recon) and 4 benign types (interactive login, web browsing, CI automation bursts). Attacks are synthetic and reproducible by seed; see **Limitations**.
- **Metrics.** Precision, recall, false-positive rate (FPR), F1, reported as **mean ± std over {len(TEST_SEEDS)} test seeds**. Plus ROC AUC and PR average-precision for the ML scorer, per-attack-type recall, and detection delay.

## 1. Overall performance (mean ± std over {len(TEST_SEEDS)} seeds)

| model | precision | recall | FPR | F1 |
|-------|-----------|--------|-----|----|
{metric_rows()}

*Reading it:* the naive baseline and the rules do well on obvious attacks but each miss whole categories. The ML detector catches what the rules miss, at the cost of false positives: its FPR is high by design, because it is only stage 1. It flags 58% of users fumbling a password and 25% of long admin sessions, and under 5% of other normal traffic. Stage 2, the decider, sorts these out. With the AI deciding, 9 of 1000 normal users were blocked, briefly (see `ai-impact.md`). **Fused** gives the best recall.

## 2. ML scorer — threshold-independent quality

The precision/recall above are at one operating threshold. Sweeping the threshold shows the scorer's quality across all operating points:

- **ROC AUC = {auc:.3f}** · **PR average-precision = {ap:.3f}**  *(1.0 = perfect; 0.5 AUC = random)*

![ROC curve](eval/roc.png) ![Precision-Recall curve](eval/pr.png)

## 3. Recall by attack type ({n_attack} attack groups)

This is where the "complementary" claim is quantified — which approach catches which attack.

| attack type | n | rules recall | ml recall | fused recall |
|-------------|---|--------------|-----------|--------------|
{type_rows()}

*Reading it:* the rules own the fast/bursty and enumeration attacks; the ML owns the slow and very-slow brute force the rules can't see. Neither dominates — together they cover both.

## 4. Detection delay (events until first detection, seed {TEST_SEEDS[0]})

How quickly each approach reacts, measured in events seen before it first fires (and how many of that type it detected at all).

| attack type | rules: events to detect (detected) | ml: events to detect (detected) |
|-------------|-------------------------------------|---------------------------------|
{delay_rows()}

*Note — offline quality vs live detection:* Section 3 scores each IP's **whole** group (the model's discriminative ability), while this table measures the **live** detectors, which only see a sliding window. `ssh_very_slow_bruteforce` is the instructive case: its 60–180 s gaps never fill any rule window or the 120 s ML window. In the first version the model *could* separate it offline (Section 3) but no live detector fired (0/40). A second, 900 s window over SSH logins only now catches it live, after about 4 attempts. To make the longer window safe, the model is also trained on long normal admin sessions; without them, every long admin session looked anomalous (ADR-003). The gap between "the model can tell" and "the live system reacts in time" is itself a finding.

## Limitations

- **Synthetic attacks.** The synthetic attack generators in `synth.py` produce attacks 1–7 above. The fast/bursty generators are shaped around the same behaviour the rules target, so rules naturally score very high on them — this is a property of the test data, not evidence the rules are flawless. The slow/stealth generators are the controlled case that exposes the rules' blind spot. A small amount of **real** captured attack data is also used elsewhere (`victim/logs/`), but a production claim would need real-world traffic at scale.
- **Single host, lab conditions.** Results do not account for the variety of a real network.
- **Benign realism.** Benign traffic is modelled (interactive, web, CI); real benign traffic is more varied, which would raise the observed FPR.

Reproduce: `python3 victim/ml_train.py && python3 victim/evaluate.py`.
"""
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(report)
    print(f"[evaluate] AUC={auc:.3f} AP={ap:.3f}; wrote {OUT} and {IMG_DIR}/")


if __name__ == "__main__":
    main()
