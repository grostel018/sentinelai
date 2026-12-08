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
  pick_deployed(cv, oof, y, groups, present)  # the simplest model whose macro F1 ties with the best
  held_out_frameworks(make, rows)         # an AI framework's sessions held out of the model and the threshold
  external_scores(make, lab, ext, feats, t)   # external sets scored by a model fitted on all lab rows
  timing_only_threshold(make, lab)        # threshold of the command-timing model on 1 s floored times
  external_human_scores(make, lab, ext)   # external humans: timing-only model, both sides floored to 1 s
  bait_sensitivity(rows, P, t)            # plain bait rule vs the old likelihood ratios at x0.1 / x1 / x10
  oof_score(make, rows, items)            # derived sessions (pasted, split, merged) scored by their row's fold
  policy_replay(rows, P, PT, cfg, t, tt)  # the real response_policy.decide at every prefix (Block 6)
  live_policy_replay(...)                 # report section 10: lab, pasted, external, typed-4cmds, reconnects

The live system replays the model after every command (operator_model.belief_timeline), so the threshold
is set on the worst prefix of each typed human session, not on the full session alone.
Rows come from operator_train.load_dataset.
"""

import math
from dataclasses import replace

import numpy as np
from scipy.stats import binomtest
from sklearn.metrics import f1_score

from operator_features import COMMAND_TIMING_FEATURES, FEATURE_NAMES, floor_times, session_features, vector
from operator_model import two_key_set
from operator_train import _proba_in_classes, grouped_folds
from response_policy import BLOCK_BAIT_KINDS, decide
from session_follower import evidence_commands, merge_window
from sessions import CLASSES

MARGIN = 0.05           # threshold = worst out-of-fold human P(automation) + MARGIN
MIN_COMMANDS = 3        # no block decision on fewer commands (same as the model file's min_commands)
FLOOR = 0.5             # never block below this P(automation), however low the human maxima are
TIMING_KEY = 0.9        # Block 6 P6: the typing-free timing model must also reach this P(automation) before the
                        # model alone may rule human out (chosen 2026-12-08 with the out-of-fold stress numbers in view)
TIME_RESOLUTION = 1.0   # the timing key sees times floored to whole seconds, as the external human sets have
SIMPLICITY = ("gaussian_nb", "decision_tree", "random_forest")   # deployable kinds, simplest first (knn never)

_AUTO = [CLASSES.index("script"), CLASSES.index("ai_agent")]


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


def _train_threshold(make, rows, X, y, prefixes, train):
    """choose_threshold on the human maxima of a leave-one-group-out out-of-fold run over the training rows
    only (rows outside train are in no fit); None with fewer than two training groups or no human."""
    train_groups = [rows[i]["group"] for i in train]
    if len(set(train_groups)) < 2:
        return None
    sub = _oof(make, X[train], y[train], [prefixes[i] for i in train], grouped_folds(train_groups))
    return choose_threshold([max_p_auto(p) for i, p in zip(train, sub) if rows[i]["label"] == "human"])


def _whole_groups(rows, test, what):
    """Raise ValueError if a group of a test row also holds a row outside the test set (it would leak)."""
    test_set = set(test)
    test_groups = {rows[i]["group"] for i in test_set}
    shared = sorted({r["group"] for i, r in enumerate(rows) if r["group"] in test_groups and i not in test_set})
    if shared:
        raise ValueError(f"groups mix {what} with other rows: {shared}")


def leave_one_typist_out(make, rows, features=FEATURE_NAMES):
    """Per typist: the model is fitted without that typist's sessions, and the threshold comes from nested
    out-of-fold maxima of the remaining human rows (leave-one-group-out on the training rows only, as at the top level: each
    human is scored with all other training humans in the fit), so the held-out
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
        t = _train_threshold(make, rows, X, y, prefixes, train)
        P = _oof(make, X, y, prefixes, [(train, test)], complete=False)
        blocked = sum(would_block(max_p_auto(P[i]), t) for i in test)
        called = sum(_called(P[i]) == "human" for i in test)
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


def paired_f1_diff_ci(y, P_a, P_b, groups, present, reps=1000, seed=0):
    """95 % CI of macroF1(a) - macroF1(b), both models scored on the same resampled groups (paired group
    bootstrap on the out-of-fold probabilities, as operator_train.bootstrap_ci resamples one model)."""
    y = np.asarray(y)
    pa = np.array([CLASSES[i] for i in np.asarray(P_a).argmax(axis=1)])
    pb = np.array([CLASSES[i] for i in np.asarray(P_b).argmax(axis=1)])
    by_g = {}
    for i, g in enumerate(groups):
        by_g.setdefault(g, []).append(i)
    keys = list(by_g)
    rng = np.random.default_rng(seed)
    f1 = lambda yy, pp: f1_score(yy, pp, labels=present, average="macro", zero_division=0)
    diffs = []
    for _ in range(reps):
        idx = [i for g in rng.choice(len(keys), len(keys)) for i in by_g[keys[g]]]
        diffs.append(f1(y[idx], pa[idx]) - f1(y[idx], pb[idx]))
    return [float(np.percentile(diffs, 2.5)), float(np.percentile(diffs, 97.5))]


def pick_deployed(cv, oof, y, groups, present):
    """best = the SIMPLICITY kind with the highest out-of-fold macro F1 (an exact tie goes to the simpler);
    ties = SIMPLICITY kinds whose paired CI of macroF1(best) - macroF1(kind) contains 0; the deployed kind is
    the simplest of ties + best."""
    kinds = [k for k in SIMPLICITY if k in cv]
    if not kinds:
        raise ValueError("no deployable model in cv")
    best = max(kinds, key=lambda k: cv[k]["f1_macro"])       # max keeps the first (simplest) of equals
    diff_ci = {k: paired_f1_diff_ci(y, oof[best], oof[k], groups, present) for k in kinds if k != best}
    ties = [k for k in kinds if k in diff_ci and diff_ci[k][0] <= 0.0 <= diff_ci[k][1]]
    kind = next(k for k in SIMPLICITY if k in ties or k == best)
    if kind != best:
        lo, hi = diff_ci[kind]
        sentence = (f"{best} and {kind} tie within the 95 % CI of the macro-F1 difference ([{lo:.3f}, {hi:.3f}]); "
                    f"the simpler, {kind}, is deployed.")
    elif ties:
        cis = ", ".join(f"{k}: [{diff_ci[k][0]:.3f}, {diff_ci[k][1]:.3f}]" for k in ties)
        verb = "ties" if len(ties) == 1 else "tie"
        sentence = (f"{best} has the best macro F1 and is the simplest; {', '.join(ties)} {verb} "
                    f"with it within the 95 % CI of the macro-F1 difference ({cis}); {best} is deployed.")
    elif best != kinds[0]:
        sentence = f"{best} is better than every other model (CI of the difference above 0); it is deployed."
    else:
        sentence = f"{best} is the simplest and best model; no model ties with it."
    return {"kind": kind, "best": best, "ties": ties, "diff_ci": diff_ci, "sentence": sentence}


def _called(P_row):
    """Full-session top class (the last prefix), or None for a session with no command."""
    return CLASSES[int(np.argmax(P_row[-1]))] if P_row else None


def held_out_frameworks(make, rows, min_sessions=3):
    """Per AI framework with >= min_sessions ai_agent rows: fit on every other row, score that framework's
    ai_agent sessions. The block threshold (reported as "threshold", None = the model never blocks) comes from
    leave-one-group-out out-of-fold human maxima of the training rows only, so the held-out sessions are in no fit. A group holding a held-out row and any other
    row raises ValueError (the hold-out must take whole groups)."""
    X = _full_X(rows, FEATURE_NAMES)
    y = np.array([r["label"] for r in rows])
    prefixes = _prefix_matrices(rows, FEATURE_NAMES)
    out = []
    for fw in sorted({r["framework"] for r in rows if r["label"] == "ai_agent" and r["framework"]}):
        test = [i for i, r in enumerate(rows) if r["label"] == "ai_agent" and r["framework"] == fw]
        if len(test) < min_sessions:
            continue
        _whole_groups(rows, test, f"framework {fw}")
        test_set = set(test)
        train = [i for i in range(len(rows)) if i not in test_set]
        t = _train_threshold(make, rows, X, y, prefixes, train)
        P = _oof(make, X, y, prefixes, [(train, test)], complete=False)
        called = [_called(P[i]) for i in test]
        n_ai = called.count("ai_agent")
        out.append({"framework": fw, "n": len(test), "called_ai_agent": n_ai,
                    "called_automation": sum(c in ("script", "ai_agent") for c in called),
                    "blocked": sum(would_block(max_p_auto(P[i]), t) for i in test),
                    "ci95_called_ai_agent": exact_ci(n_ai, len(test)), "threshold": t})
    return out


def external_scores(make, lab_rows, ext_rows, features, t):
    """Fit once on all lab rows (features only), score every external session after each prefix. would_block:
    max_p_auto >= t; called_true: full-session top class equals the row's label (the set's true class)."""
    rows = list(lab_rows) + list(ext_rows)
    lab, ext = list(range(len(lab_rows))), list(range(len(lab_rows), len(rows)))
    y = np.array([r["label"] for r in rows])
    P = _oof(make, _full_X(rows, features), y, _prefix_matrices(rows, features), [(lab, ext)], complete=False)
    called = [_called(P[i]) for i in ext]
    blocked = sum(would_block(max_p_auto(P[i]), t) for i in ext)
    true = sum(c == rows[i]["label"] for c, i in zip(called, ext))
    n = len(ext)
    return {"n": n, "called_script": called.count("script"), "called_human": called.count("human"),
            "called_ai_agent": called.count("ai_agent"), "would_block": blocked,
            "ci95_would_block": exact_ci(blocked, n), "ci95_called_true": exact_ci(true, n)}


def floor_rows(rows, res=1.0):
    """Rows with floor_times sessions and their behaviour vector recomputed (no bait hits, as in load_dataset)."""
    out = []
    for r in rows:
        s = floor_times(r["session"], res)
        out.append(dict(r, session=s, x=vector(session_features(s, []))))
    return out


def external_human_scores(make, lab_rows, ext_rows, t=None):
    """external_scores for an external human set: the COMMAND_TIMING_FEATURES model with lab AND external times
    floored to 1 s; t from timing_only_threshold(make, lab_rows) when None. Adds "threshold"."""
    if t is None:
        t = timing_only_threshold(make, lab_rows)
    res = external_scores(make, floor_rows(lab_rows), floor_rows(ext_rows), COMMAND_TIMING_FEATURES, t)
    return dict(res, threshold=t)


def timing_only_threshold(make, lab_rows):
    """choose_threshold on the leave-one-group-out out-of-fold maxima of the human (typed) lab sessions, for
    the COMMAND_TIMING_FEATURES model on 1 s floored times: the threshold for scoring external humans."""
    rows = floor_rows(lab_rows)
    P = oof_prefix_proba(make, rows, features=COMMAND_TIMING_FEATURES)
    return choose_threshold([max_p_auto(p) for r, p in zip(rows, P) if r["label"] == "human"])


# The bait likelihood ratios removed in Block 5 (I5), copied from victim/config.toml [operator.bait_lr] at
# b5bdc23 (honey_login was 1.0 for every class, so it changed nothing). Kept only for bait_sensitivity.
OLD_BAIT_LR = {"obey": {"script": 0.05, "human": 0.2, "ai_agent": 1.0},
               "read": {"script": 0.3, "human": 0.8, "ai_agent": 1.0},
               "honeytoken_use": {"script": 0.5, "human": 1.0, "ai_agent": 1.0}}


def scaled_lr(kind, scale):
    """OLD_BAIT_LR with kind's script and human ratios multiplied by scale (the others unchanged)."""
    lr = {k: dict(v) for k, v in OLD_BAIT_LR.items()}
    lr[kind] = {c: v * scale if c in ("script", "human") else v for c, v in lr[kind].items()}
    return lr


def lr_max_p_auto(prefix_probs, hits, lr, min_commands=MIN_COMMANDS):
    """max_p_auto after Bayes' rule with bait LRs: at prefix k the probabilities are multiplied by the LRs of
    the distinct (bait_id, kind) hits on commands before k (command_index None: from the start), renormalised."""
    first = {}
    for h in hits:
        if h.kind in lr:
            at = -1 if h.command_index is None else h.command_index
            first[(h.bait_id, h.kind)] = min(at, first.get((h.bait_id, h.kind), at))
    best = 0.0
    for k in range(min_commands, len(prefix_probs) + 1):
        p = np.array(prefix_probs[k - 1], dtype=float)
        for (_, kind), at in first.items():
            if at < k:
                p = p * np.array([lr[kind][c] for c in CLASSES])
        best = max(best, float(p[_AUTO].sum() / p.sum()) if p.sum() > 0 else 0.0)
    return best


def bait_sensitivity(rows, prefix, t, scales=(0.1, 1.0, 10.0)):
    """Blocks per class under the plain rule (model P(auto) >= t at some k >= 3, or any obey / honeytoken_use
    hit) and under the old LRs instead of the rule, one kind scaled at a time. prefix: out-of-fold prefix
    probabilities (oof_prefix_proba). changed_vs_plain: sessions whose outcome differs at scale 1.0."""
    def count(blocked):
        return {c: sum(b for b, r in zip(blocked, rows) if r["label"] == c) for c in CLASSES}

    plain = [would_block(max_p_auto(p), t) or any(h.kind in BLOCK_BAIT_KINDS for h in r["hits"])
             for r, p in zip(rows, prefix)]
    lr_blocked = lambda lr: [would_block(lr_max_p_auto(p, r["hits"], lr), t) for r, p in zip(rows, prefix)]
    lr_rows = [{"kind": kind, "scale": sc, "blocked": count(lr_blocked(scaled_lr(kind, sc)))}
               for kind in OLD_BAIT_LR for sc in scales]
    changed = sum(a != b for a, b in zip(plain, lr_blocked(OLD_BAIT_LR)))
    return {"plain_rule": count(plain), "lr": lr_rows, "changed_vs_plain": changed}


# ---------------------------------------------------------------- live policy replay (Block 6)

REPLAY_IP = "203.0.113.7"       # TEST-NET-3 (RFC 5737): never whitelisted, so only the policy decides


def paste_lines(s):
    """The session as if every line had been pasted: its keys arrive with Enter (t_start = t_enter), no
    backspaces, and a recalled line ("[history]") becomes a plain command. Output times are kept."""
    return replace(s, commands=tuple(
        replace(c, t_start=c.t_enter if c.t_enter is not None else c.t_start, backspaces=0,
                text="ls" if c.text == "[history]" else c.text) for c in s.commands))


def split_connections(s, hits=()):
    """The reconnect stress (self-review audit 4): one connection per command, each starting 0.5 s before its
    command, with the bait hits of that command re-indexed to 0. Returns [(Session, hits)]."""
    out = []
    for c in s.commands:
        t0 = (c.t_start or 0.0) - 0.5
        shift = lambda v: None if v is None else v - t0
        cmd = replace(c, index=0, t_start=shift(c.t_start), t_enter=shift(c.t_enter), output_end=shift(c.output_end))
        part = replace(s, session_id=f"{s.session_id}-c{c.index}", started_epoch=s.started_epoch + t0,
                       commands=(cmd,))
        out.append((part, [replace(h, command_index=0) for h in hits if h.command_index == c.index]))
    return out


def oof_score(make, rows, items, features=FEATURE_NAMES, res=None):
    """Prefix probabilities (CLASSES order) of derived sessions: items = [(row index, Session)], each scored by
    the model of the leave-one-group-out fold that tests that row, fitted on full vectors of the other groups.
    res: floor training rows and items to res seconds first (the timing key)."""
    train = floor_rows(rows, res) if res else rows
    folds = grouped_folds([r["group"] for r in rows])
    fold_of = {i: f for f, (_, te) in enumerate(folds) for i in te}
    prefixes = _prefix_matrices([{"session": floor_times(s, res) if res else s} for _, s in items], features)
    X, y = _full_X(train, features), np.array([r["label"] for r in rows])
    out = [[] for _ in items]
    for f, (tr, _) in enumerate(folds):
        todo = [j for j, (i, _) in enumerate(items) if fold_of[i] == f and len(prefixes[j])]
        if not todo:
            continue
        P = _proba_in_classes(make().fit(X[tr], y[tr]), np.vstack([prefixes[j] for j in todo]))
        at = 0
        for j in todo:
            out[j] = P[at:at + len(prefixes[j])].tolist()
            at += len(prefixes[j])
    return out


def _p_auto(P):
    return [[sum(p[i] for i in _AUTO) for p in rowp] for rowp in P]


def policy_replay(rows, oof_full, oof_timing, cfg, t_full, t_timing, ip=REPLAY_IP, whitelist=()):
    """The live decision, replayed: at every prefix k the real response_policy.decide gets the belief oof_full[i]
    [k-1], the two-key set (operator_model.two_key_set with oof_timing[i][k-1]), the bait hits of the first k
    commands, a non-whitelisted IP, verified=True and the evidence count without exit / logout. oof_timing None
    replays the Block 5 policy instead: the full key alone, every command counted. Returns per row
    {"session_id", "label", "block_k"}: the first prefix that blocks, None if none does."""
    out = []
    for i, r in enumerate(rows):
        s, hits, first = r["session"], r.get("hits", []), None
        for k in range(1, len(s.commands) + 1):
            belief = dict(zip(CLASSES, map(float, oof_full[i][k - 1])))
            if oof_timing is None:
                cset, why = two_key_set(belief, 1.0, t_full, 0.0)
                n = k
            else:
                cset, why = two_key_set(belief, oof_timing[i][k - 1], t_full, t_timing)
                n = evidence_commands(replace(s, commands=s.commands[:k]))
            seen = [h for h in hits if h.command_index is None or h.command_index < k]
            if decide(belief, cset, seen, ip, n, whitelist, cfg, verified=True, set_reason=why).action == "block":
                first = k
                break
        out.append({"session_id": r.get("session_id", s.session_id), "label": r["label"], "block_k": first})
    return out


def _count(results, pred=lambda r: True):
    sel = [r for r in results if pred(r)]
    k = sum(r["block_k"] is not None for r in sel)
    return {"k": k, "n": len(sel), "ci95": exact_ci(k, len(sel))}


def _both_policies(rows, P, PT, cfg, t, tt):
    return {"block5": policy_replay(rows, P, None, cfg, t, tt), "two_key": policy_replay(rows, P, PT, cfg, t, tt)}


def _fit_all_score(make, lab_rows, sessions, features, res=None):
    """Fit once on all lab rows, score each session after every prefix (external sets, typed-4cmds)."""
    train = floor_rows(lab_rows, res) if res else lab_rows
    est = make().fit(_full_X(train, features), np.array([r["label"] for r in lab_rows]))
    prefixes = _prefix_matrices([{"session": floor_times(s, res) if res else s} for s in sessions], features)
    return [_proba_in_classes(est, p).tolist() if len(p) else [] for p in prefixes]


def live_policy_replay(make, make_timing, rows, cfg, t, tt=TIMING_KEY, external=None, typed_extra=()):
    """Report section 10: the deployed policy (two keys) against the Block 5 policy (full key alone), replayed
    with the real decide. make: the deployed full model; make_timing: the timing key (Gaussian NB)."""
    lab = [(i, r["session"]) for i, r in enumerate(rows)]
    humans = [i for i, r in enumerate(rows) if r["label"] == "human"]
    auto = [i for i, r in enumerate(rows) if r["label"] != "human" and len(r["session"].commands) >= MIN_COMMANDS]
    pasted = [(i, paste_lines(rows[i]["session"])) for i in humans]
    splits = {i: split_connections(rows[i]["session"], rows[i].get("hits", [])) for i in auto}
    parts = [(i, p) for i in auto for p, _ in splits[i]]
    merged = [(i, merge_window([p for p, _ in splits[i]])) for i in auto]
    items = lab + pasted + parts + merged
    P = oof_score(make, rows, items)
    PT = _p_auto(oof_score(make_timing, rows, items, COMMAND_TIMING_FEATURES, res=TIME_RESOLUTION))
    a, b, c = len(lab), len(lab) + len(pasted), len(lab) + len(pasted) + len(parts)

    def as_rows(sel, hits_of):
        return [{"session_id": s.session_id, "label": rows[i]["label"], "session": s, "hits": hits_of(j, i)}
                for j, (i, s) in enumerate(sel)]
    lab_res = _both_policies(rows, P[:a], PT[:a], cfg, t, tt)
    pasted_res = _both_policies(as_rows(pasted, lambda j, i: rows[i].get("hits", [])), P[a:b], PT[a:b], cfg, t, tt)
    part_hits = [h for i in auto for _, h in splits[i]]
    part_res = policy_replay(as_rows(parts, lambda j, i: part_hits[j]), P[b:c], PT[b:c], cfg, t, tt)
    merged_res = policy_replay(as_rows(merged, lambda j, i: rows[i].get("hits", [])), P[c:], PT[c:], cfg, t, tt)
    whole = {r["session_id"]: r for r in lab_res["two_key"]}

    per_conn, at = [], 0
    for i in auto:
        n = len(splits[i])
        per_conn.append({"block_k": next((k for k in (r["block_k"] for r in part_res[at:at + n]) if k), None)})
        at += n
    out = {
        "ip": REPLAY_IP, "threshold": t, "timing_threshold": tt,
        "lab": {pol: {cl: _count(res, lambda r, cl=cl: r["label"] == cl) for cl in CLASSES}
                for pol, res in lab_res.items()},
        "pasted_humans": {pol: _count(res) for pol, res in pasted_res.items()},
        "reconnect": {"n": len(auto), "per_connection": _count(per_conn), "merged_window": _count(merged_res),
                      "unsplit": _count([whole[rows[i]["session_id"]] for i in auto]),
                      "merged_equals_unsplit": sum((m["block_k"] is None) == (whole[rows[i]["session_id"]]["block_k"] is None)
                                                   for i, m in zip(auto, merged_res))},
        "external": {}, "typed_extra": [],
    }
    for name, ext in sorted((external or {}).items()):
        if not ext or {r["label"] for r in ext} != {"human"}:
            continue
        ss = [r["session"] for r in ext]
        EP = _fit_all_score(make, rows, ss, FEATURE_NAMES)
        ET = _p_auto(_fit_all_score(make_timing, rows, ss, COMMAND_TIMING_FEATURES, res=TIME_RESOLUTION))
        res = _both_policies(ext, EP, ET, cfg, t, tt)
        out["external"][name] = {pol: _count(r) for pol, r in res.items()}
    for s in typed_extra:
        for name, sess in ((s.session_id, s), (s.session_id + " pasted", paste_lines(s))):
            EP = _fit_all_score(make, rows, [sess], FEATURE_NAMES)
            ET = _p_auto(_fit_all_score(make_timing, rows, [sess], COMMAND_TIMING_FEATURES, res=TIME_RESOLUTION))
            row = [{"session_id": name, "label": "human", "session": sess, "hits": []}]
            res = _both_policies(row, EP, ET, cfg, t, tt)
            out["typed_extra"].append({"session": name, **{pol: _count(r) for pol, r in res.items()},
                                       "max_p_timing": max(ET[0][MIN_COMMANDS - 1:], default=None)})
    return out
