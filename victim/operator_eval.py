#!/usr/bin/env python3
"""
operator_eval.py — out-of-sample evaluation of the "who is at the keyboard" model (desktop: needs sklearn, scipy).

Every number reported for the model comes from here, and every one is out of sample: a session is only ever
scored by a model fitted without its group (run), and the block threshold a session is judged against never
saw that session either. All functions take a model FACTORY ("make", as in operator_train.make_models()),
never a fitted estimator, so a caller cannot hand in a model that was trained on the rows it evaluates.

  P = oof_prefix_proba(make, rows)        # per row, CLASSES-ordered probabilities after commands 1..n
  m = max_p_auto(P[i])                    # worst P(script)+P(ai_agent) over prefixes k >= MIN_COMMANDS
  t = choose_threshold([m for human rows])  # max + MARGIN, None if above 1 (the model never rules human out)
  nested_human_errors({id: m})            # each human judged by a threshold from the OTHER humans
  leave_one_typist_out(make, rows)        # a whole typist held out of the model and of the threshold
  replay_summary(rows, P, t)              # blocks per class: model, bait rule, either

The live system replays the model after every command (operator_model.belief_timeline), so the threshold
is set on the worst prefix of each typed human session, not on the full session alone.
Rows come from operator_train.load_dataset.
"""

import numpy as np
from scipy.stats import binomtest
from sklearn.model_selection import GroupKFold

from operator_features import FEATURE_NAMES, session_features, vector
from operator_train import _proba_in_classes, grouped_folds
from response_policy import BLOCK_BAIT_KINDS
from sessions import CLASSES

MARGIN = 0.05           # threshold = worst out-of-fold human P(automation) + MARGIN
MIN_COMMANDS = 3        # no block decision on fewer commands (same as the model file's min_commands)
FLOOR = 0.5             # never block below this P(automation), however low the human maxima are
NESTED_SPLITS = 10      # GroupKFold splits for thresholds computed inside a held-out fold (speed)

_AUTO = [CLASSES.index("script"), CLASSES.index("ai_agent")]
_HUMAN = CLASSES.index("human")


def _cols(features):
    return [FEATURE_NAMES.index(f) for f in features]


def _prefix_matrices(rows, features):
    """Per row: an (n, len(features)) array, line k-1 = features of the first k commands (no bait hits)."""
    cols = _cols(features)
    out = []
    for r in rows:
        s = r["session"]
        lines = [[vector(session_features(s, [], upto=k))[c] for c in cols] for k in range(1, len(s.commands) + 1)]
        out.append(np.array(lines, dtype=float).reshape(len(lines), len(cols)))
    return out


def _oof(make, X, y, prefixes, folds, complete=True):
    """Row index -> prefix probabilities, each row from the fit of the one fold that tests it. complete: every
    row must be tested exactly once (rows of a fold not tested are left out of the result otherwise)."""
    out = {}
    for tr, te in folds:
        for i in te:
            if i in out:
                raise ValueError(f"row {i} is in more than one test fold")
            out[i] = []
        est = make().fit(X[tr], y[tr])
        te = [i for i in te if len(prefixes[i])]
        if te:
            P = _proba_in_classes(est, np.vstack([prefixes[i] for i in te]))
            at = 0
            for i in te:
                n = len(prefixes[i])
                out[i] = P[at:at + n].tolist()
                at += n
    if complete:
        missing = [i for i in range(len(prefixes)) if i not in out]
        if missing:
            raise ValueError(f"rows {missing} are in no test fold")
        return [out[i] for i in range(len(prefixes))]
    return out


def _full_X(rows, features):
    cols = _cols(features)
    return np.array([[r["x"][c] for c in cols] for r in rows], dtype=float).reshape(len(rows), len(cols))


def oof_prefix_proba(make, rows, features=FEATURE_NAMES, folds=None):
    """For every row, the CLASSES-ordered probabilities after each prefix k = 1..n, each from a model fitted
    (on full-session vectors) without that row's test fold. folds: list of (train_idx, test_idx) covering
    every row once; None = leave-one-group-out on row["group"]."""
    if folds is None:
        folds = grouped_folds([r["group"] for r in rows])
    y = np.array([r["label"] for r in rows])
    return _oof(make, _full_X(rows, features), y, _prefix_matrices(rows, features), folds)


def max_p_auto(prefix_probs, min_commands=MIN_COMMANDS):
    """Max over prefixes k >= min_commands of P(script) + P(ai_agent); 0.0 if the session is shorter."""
    vals = [sum(p[i] for i in _AUTO) for p in prefix_probs[min_commands - 1:]]
    return max(vals) if vals else 0.0


def choose_threshold(human_max_p_auto, margin=MARGIN, floor=FLOOR):
    """max(floor, worst human + margin); None (never rule human out) if worst human + margin is above 1.0
    or there are no humans. The floor keeps a model that gives every human P(auto) 0 from blocking on a
    5 % automation guess."""
    if not human_max_p_auto:
        return None
    t = max(human_max_p_auto) + margin
    return None if t > 1.0 else max(floor, t)


def would_block(p, t):
    return t is not None and p >= t


def exact_ci(k, n):
    """Clopper-Pearson 95 % interval for k of n; [None, None] when n == 0."""
    if n == 0:
        return [None, None]
    ci = binomtest(k, n).proportion_ci(0.95, method="exact")
    return [float(ci.low), float(ci.high)]


def nested_human_errors(human_max):
    """Each human session judged against a threshold chosen from all OTHER human sessions."""
    errors = []
    for h, m in human_max.items():
        t = choose_threshold([v for o, v in human_max.items() if o != h])
        if would_block(m, t):
            errors.append(h)
    n = len(human_max)
    return {"errors": errors, "k": len(errors), "n": n, "ci95": exact_ci(len(errors), n)}


def _group_kfold(groups, splits=NESTED_SPLITS):
    """Grouped folds over these rows, at most `splits` of them; [] when there are fewer than 2 groups."""
    k = min(splits, len(set(groups)))
    if k < 2:
        return []
    idx = np.zeros(len(groups))
    return [(list(map(int, tr)), list(map(int, te))) for tr, te in GroupKFold(n_splits=k).split(idx, idx, groups)]


def leave_one_typist_out(make, rows, features=FEATURE_NAMES):
    """Per typist: the model is fitted without that typist's sessions, and the threshold comes from nested
    out-of-fold maxima of the remaining human rows (GroupKFold on the training rows only), so the held-out
    typist is in no fit at all. Every group must belong to one typist (or none), so the hold-out takes whole
    groups; a mixed group raises ValueError. threshold is reported (None = no human left to set it). blocked = held-out sessions whose max_p_auto reaches that threshold;
    called_human = held-out sessions whose full-session top class is human."""
    typists_of = {}
    for r in rows:
        typists_of.setdefault(r["group"], set()).add(r["typist"])
    mixed = sorted(g for g, ts in typists_of.items() if len(ts) > 1)
    if mixed:   # holding out a typist must hold out whole groups; a shared group would leak either way
        raise ValueError(f"groups mix typists: {mixed}")
    X = _full_X(rows, features)
    y = np.array([r["label"] for r in rows])
    prefixes = _prefix_matrices(rows, features)
    out = []
    for typist in sorted({r["typist"] for r in rows if r["typist"]}):
        test = [i for i, r in enumerate(rows) if r["typist"] == typist]
        train = [i for i, r in enumerate(rows) if r["typist"] != typist]
        # threshold: nested out-of-fold on the training rows only
        sub_folds = _group_kfold([rows[i]["group"] for i in train])
        if sub_folds:
            sub = _oof(make, X[train], y[train], [prefixes[i] for i in train], sub_folds)
            t = choose_threshold([max_p_auto(p) for i, p in zip(train, sub) if rows[i]["label"] == "human"])
        else:
            t = None
        P = _oof(make, X, y, prefixes, [(train, test)], complete=False)
        blocked = sum(would_block(max_p_auto(P[i]), t) for i in test)
        called = sum(bool(P[i]) and int(np.argmax(P[i][-1])) == _HUMAN for i in test)
        out.append({"typist": typist, "n": len(test), "called_human": called, "blocked": blocked,
                    "ci95_blocked": exact_ci(blocked, len(test)), "threshold": t})
    return out


def replay_summary(rows, prefix, t):
    """Blocks per class from out-of-fold prefix probabilities: by the model (max_p_auto >= t), by the bait
    rule (an obey / honeytoken_use hit), by either."""
    res = {}
    for c in CLASSES:
        idx = [i for i, r in enumerate(rows) if r["label"] == c]
        model = {i for i in idx if would_block(max_p_auto(prefix[i]), t)}
        bait = {i for i in idx if any(h.kind in BLOCK_BAIT_KINDS for h in rows[i]["hits"])}
        res[c] = {"n": len(idx), "blocked_by_model": len(model), "blocked_by_bait": len(bait),
                  "blocked_any": len(model | bait), "ci95_any": exact_ci(len(model | bait), len(idx))}
    res["humans"] = [{"session_id": r["session_id"], "typist": r["typist"], "max_p_auto": max_p_auto(p)}
                     for r, p in zip(rows, prefix) if r["label"] == "human"]
    res["source"] = "out_of_fold"
    return res
