"""
calibration.py — are the model's probabilities honest? Brier score, expected calibration error (ECE), reliability bins.

The live policy acts on probabilities (it blocks when P(script) + P(ai_agent) passes a threshold), and the deployed
kind is Gaussian Naive Bayes, whose scores are known to be "too extreme" (Zadrozny & Elkan 2001). Accuracy and F1 only
look at the arg-max, so they cannot tell whether "P = 0.98" means 98 %. This module measures it on the out-of-fold
probabilities that operator_train.py already computes. It only measures: nothing here changes the model.

  brier(y, P)              multiclass Brier score, mean over rows of sum_k (P_k - [y == k])^2; 0 best, 2 worst
  ece(conf, outcome)       |observed frequency - mean confidence| per bin, weighted by bin size
  top_label(y, P)          confidence = max P, outcome = arg-max is right   (confidence calibration)
  classwise_ece(y, P)      one-vs-rest ECE per class, averaged             (Kull et al. 2019)
  summary(labels, P, ...)  all of the above, plus the binary "automated vs human" view the policy uses

Bins are EQUAL-MASS (same number of rows per bin), not equal-width: on a small set they have the lower bias
(Roelofs et al. 2022; Nixon et al. 2019). Sorting is stable, so ties give the same bins every run. Standard library
only, so it also runs on the victim.
"""

DEFAULT_BINS = 10
CONFIDENT = 0.99          # a wrong answer at or above this confidence is a "confident error"


def _check(a, b):
    if len(a) != len(b):
        raise ValueError(f"length mismatch: {len(a)} vs {len(b)}")


def brier(y_idx, P):
    """Multiclass Brier score; y_idx = true class index per row, P = probability rows. None when empty."""
    _check(y_idx, P)
    if not y_idx:
        return None
    return sum(sum((p - (1.0 if k == y else 0.0)) ** 2 for k, p in enumerate(row))
               for y, row in zip(y_idx, P)) / len(y_idx)


def brier_binary(outcome, p):
    """Binary Brier score (mean squared error of a probability against 0/1). None when empty."""
    _check(outcome, p)
    if not outcome:
        return None
    return sum((q - o) ** 2 for o, q in zip(outcome, p)) / len(outcome)


def equal_mass_bins(order, n_bins):
    """Split the list `order` into min(n_bins, len) consecutive chunks whose sizes differ by at most one."""
    n = len(order)
    k = max(1, min(n_bins, n))
    size, extra = divmod(n, k)
    out, i = [], 0
    for b in range(k):
        j = i + size + (1 if b < extra else 0)
        out.append(order[i:j])
        i = j
    return [b for b in out if b]


def reliability(conf, outcome, n_bins=DEFAULT_BINS):
    """Per equal-mass bin: mean confidence, observed frequency of the outcome, size. Bins in rising confidence."""
    _check(conf, outcome)
    order = sorted(range(len(conf)), key=lambda i: conf[i])          # stable: ties keep row order
    rows = []
    for b in equal_mass_bins(order, n_bins):
        rows.append({"confidence": sum(conf[i] for i in b) / len(b),
                     "frequency": sum(outcome[i] for i in b) / len(b),
                     "n": len(b)})
    return rows


def ece(conf, outcome, n_bins=DEFAULT_BINS):
    """Expected calibration error with equal-mass bins. None when empty."""
    _check(conf, outcome)
    if not conf:
        return None
    n = len(conf)
    return sum(r["n"] / n * abs(r["frequency"] - r["confidence"]) for r in reliability(conf, outcome, n_bins))


def top_label(y_idx, P):
    """(confidence, correct) per row: the largest probability and whether its class is the true one."""
    _check(y_idx, P)
    conf, correct = [], []
    for y, row in zip(y_idx, P):
        k = max(range(len(row)), key=lambda j: row[j])              # first max on ties, like numpy argmax
        conf.append(row[k])
        correct.append(1 if k == y else 0)
    return conf, correct


def classwise_ece(y_idx, P, n_bins=DEFAULT_BINS, classes=None):
    """Mean over `classes` (default: every column) of the one-vs-rest ECE of that column. None when empty."""
    _check(y_idx, P)
    if not y_idx:
        return None
    classes = list(range(len(P[0]))) if classes is None else list(classes)
    vals = [ece([row[k] for row in P], [1 if y == k else 0 for y in y_idx], n_bins) for k in classes]
    return sum(vals) / len(vals) if vals else None


def summary(labels, P, classes, auto=("script", "ai_agent"), n_bins=DEFAULT_BINS, present=None):
    """Calibration of probability rows P (columns in `classes` order) against string labels.
    present: classes that occur (classwise ECE averages over these; default all). auto: the classes whose summed
    probability the live policy thresholds; *_auto measure that binary view (automated vs not)."""
    _check(labels, P)
    classes = list(classes)
    for lab in labels:
        if lab not in classes:
            raise ValueError(f"label {lab!r} not in {classes}")
    P = [[float(v) for v in row] for row in P]
    y = [classes.index(lab) for lab in labels]
    conf, correct = top_label(y, P)
    present = classes if present is None else present
    ai = [classes.index(c) for c in auto if c in classes]
    p_auto = [sum(row[k] for k in ai) for row in P]
    is_auto = [1 if k in ai else 0 for k in y]
    n = len(y)
    return {
        "n": n,
        "n_bins": min(n_bins, n),
        "brier": brier(y, P),
        "ece_top": ece(conf, correct, n_bins),
        "ece_classwise": classwise_ece(y, P, n_bins, [classes.index(c) for c in present]),
        "brier_auto": brier_binary(is_auto, p_auto) if ai else None,
        "ece_auto": ece(p_auto, is_auto, n_bins) if ai else None,
        "mean_confidence": sum(conf) / n if n else None,
        "accuracy": sum(correct) / n if n else None,
        "n_wrong": n - sum(correct),
        "n_wrong_confident": sum(1 for c, ok in zip(conf, correct) if not ok and c >= CONFIDENT),
        "reliability_top": reliability(conf, correct, n_bins),
        "reliability_auto": reliability(p_auto, is_auto, n_bins) if ai else [],
    }
