# Block 5 — Model and evaluation remake: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** a 3-class operator model (script / human / ai_agent) whose every reported number is out-of-sample, whose
"not sure" rule is one threshold anyone can explain, with held-out framework, external bot, external human and
leave-one-typist-out scores, and a measured human error rate that Block 6 uses to keep or drop the pty rule.

**Architecture:** the model still sees behaviour only. Conformal sets and bait likelihood ratios go. One number
decides whether the model alone may block: `threshold` = the highest out-of-fold P(automation) = P(script) +
P(ai_agent) that any typed human session reaches at any prefix of ≥ 3 commands, plus 0.05 (`null` = the model never
blocks alone). Bait enters as a plain rule in `response_policy.decide`: an `obey` or `honeytoken_use` hit lifts the
"human → review" guard; a `read` hit is shown, never a trigger. A new desktop-only module `victim/operator_eval.py`
holds every out-of-fold replay and held-out test; `operator_train.py` loads data, picks the model, exports and writes
the report. One command regenerates everything: `python victim/operator_train.py`.

**Tech Stack:** Python 3.12 desktop (scikit-learn 1.9.1, numpy, scipy, matplotlib, pinned in `requirements.txt`);
victim Python 3.14 stdlib only; `unittest`.

**Spec:** `docs/dev/superpowers/plans/2026-12-02-remake-master-plan.md` (Block 5 brief) + `docs/dev/self-review-2026-12-02.md`
(D3, I4, I5, I6, I7, A1, I1–I3) + `docs/story.md`. Research: `docs/lab-notebook.md` "Block 5 research (2026-12-06)",
"Features that are hard to fake", "Typed vs pasted lines", "External human data, checked".

## Decisions (student, 2026-12-06)

| Decision | Choice | Why (and the gap it leaves) |
|---|---|---|
| Uncertainty method | **Calibrated threshold, no prediction sets.** Block on the model alone only if P(script) + P(ai_agent) ≥ `threshold`; `threshold` = max over typed human sessions and prefixes k ≥ `min_commands` (3) of the out-of-fold P(automation), + 0.05; if that exceeds 1.0 the threshold is `null` (model never blocks alone) | 9 human sessions: Mondrian gives human qhat = ∞, split conformal needs ~1000 calibration points for a tight 90 % (notebook). A threshold with measured error counts is defensible. **Gap:** no coverage guarantee; the threshold is fitted to 9 sessions from 2 typists, so its human error rate is reported out-of-sample (nested, leave-one-typist-out) with an exact 95 % CI |
| Bait | **Plain rule.** `BLOCK_BAIT_KINDS = ("obey", "honeytoken_use")` lift rule 2 and count as post-auth evidence; `read` is a dashboard reason only. `[operator.bait_lr]`, `load_bait_lr`, `_apply_lr` are removed. The old LRs survive once, as constants in the sensitivity study (×0.1 / ×10) that shows whether any decision hinged on them | 0 of 9 humans and 0 of 81 scripts ever obeyed, so LRs could not be estimated, only guessed on the same data (I5). `honey_login` (auth.log, not recordings) is not touched here: Block 6 (Claude's call: the follower never produces it) |
| Deployed model kind | **The simplest model that ties with the best.** Order `gaussian_nb` < `decision_tree` < `random_forest`; tie = the 95 % paired group-bootstrap CI of (macro F1 best − macro F1 candidate) contains 0. The report says "these models tie within CI" | I6. Today NB 0.952 vs RF 0.915 would tie. KNN stays reported, never deployed (it ships the training set) |
| New features | **`typed_line_ratio` and `history_edit_ratio`** (22 features). Ablation: timing/typing only vs timing/typing + these two vs all | Both are > 0 in typed human sessions (9/9, 7/9) and 0 in all 156 automated ones, computable from today's fixtures. **Gap:** reading-time-vs-output and `fullscreen_entries` need a parser change and a re-parse on the victim: future work, written as a limit |

Calls made by Claude while writing the plan (check them): margin 0.05; prefixes below `min_commands` ignored (rule 4
caps them at watch anyway); the external-human test uses a separate command-timing-only model with all times floored
to whole seconds, lab and external alike; proportions get Clopper–Pearson exact 95 % CIs (`scipy.stats.binomtest`);
`OperatorModel.conformal_set` is renamed `candidate_set` and the DB column `cset` keeps its name (meaning: classes not
ruled out).

## Global Constraints

- Feature freeze Fri 2026-12-12; Block 5 results must be in by 12-08 so Block 6 and the report can use them.
- The student writes all report prose; Claude supplies tables, figures, numbers and the exact limit sentences below.
- Victim code (`operator_features.py`, `operator_model.py`, `response_policy.py`, `session_follower.py`) stays stdlib-only; `operator_train.py` and `operator_eval.py` run on the desktop only.
- Tests are `unittest`: `python -m unittest discover -s tests` from `victim/`; the full suite stays green at every commit. Tests that import sklearn use `@unittest.skipUnless(HAVE_SKLEARN, ...)` like `tests/test_operator_train.py`.
- `label_sessions.py` is not rerun in this block; if it ever is, it must get `--ledger attacker/ledger-kali-b4.jsonl` (Block 4 result).
- Never commit secrets; `victim/model/operator.json` is tracked (deploy ships it); only the `*.joblib` files in `victim/model/` are gitignored. The test copy of the model is `victim/tests/data/operator_model_fixture.json`.
- Proportion rule (I19): no mutation tests, no extra statistics beyond the ones below.

## Review Focus

1. A typed human session crosses the threshold only in a prefix (e.g. after command 3) while its full session does not → the threshold and the replay use the maximum over all prefixes k ≥ 3: Task 3 test `test_threshold_uses_worst_prefix`.
2. A session is scored by a model that was trained on its own group (I4 creeping back through a helper that refits on all data) → Task 3 test `test_oof_prefix_never_sees_own_group`.
3. The Block 3 model JSON (version 2, with `qhat`) is still on the victim after this block → `OperatorModel` refuses it with a message naming `operator_train.py`: Task 2 test `test_refuses_version_2`; Task 9 redeploys.
4. A `read` bait hit on a curious human from a non-whitelisted IP blocks them (the 2026-12-02 intruder session) → Task 2 test `test_read_hit_does_not_lift_human_guard`.
5. External sessions with one command, all commands in the same second (Durand 1 s resolution), or zero gaps → timing features stay finite and the timing model still scores them: Task 5 test `test_floor_times_same_second`.

## Finding coverage

| Finding | Task | Check that fails without the fix |
|---|---|---|
| D3 statistics the data cannot carry | 2, 7 | `test_report_has_no_conformal` (no "qhat", "Mondrian", "coverage" in `operator-results.md`); `test_refuses_version_2`; every proportion in the report carries a CI (`test_render_proportions_have_ci`) |
| I4 in-sample replay | 3, 7 | `test_oof_prefix_never_sees_own_group`; results JSON `replay.source == "out_of_fold"` (`test_results_keys`); `test_eval_does_not_take_a_fitted_model` |
| I5 circular bait weights | 2, 6 | `test_config_has_no_bait_lr`; `test_bait_sensitivity_scales`; report section "Bait: plain rule vs likelihood ratios" with the ×0.1 / ×1 / ×10 table |
| I6 "best model" is a tie | 4 | `test_pick_simplest_on_tie`, `test_pick_best_when_clearly_better`; report sentence generated from the CI |
| I7 honest CIs (Block 5 part) | 3, 7 | `test_exact_ci_zero_of_nine` (0/9 → upper bound 0.336); `test_render_proportions_have_ci` |
| A1 model side (typed sessions) | 1, 3, 8 | `test_typed_line_ratio_*`, `test_history_edit_ratio`; nested and leave-one-typist-out human errors in the results; `test_typed_session_from_foreign_ip_not_blocked` (existing, now run against the retrained fixture) |
| I1 eval: held-out framework | 5 | `test_held_out_frameworks`; results key `held_out_framework` |
| I2 eval: external bots | 5 | `test_external_bots_scored`; results key `external.cowrie_zenodo21260400` |
| I3 eval: held-out model | 5, 7 | existing `held_out_generators` rows per agent model (results key `held_out`, `test_results_keys`) |

Documented-only limits (the data's limits; rendered by `render()` into a "Limits" section of
`docs/operator-results.md` with the real numbers filled in, linked from the `docs/story.md` claim list; report
section 14 Discussion):
- "The human error rate rests on {n_human} typed sessions from {n_typists} typists: {k} of {n} crossed the threshold out of sample (95 % CI {lo}–{hi} %)."
- "The threshold is set from our own typed sessions; a typist who is much faster or pastes most commands may score closer to automation."
- "Typing features can be faked by an agent that types character by character with human-like delays; that would let it avoid a block, but cannot get a person blocked."
- "External human sets have command times at 1 s resolution and no keystrokes, so they test a timing-only model, not the deployed one."
- "Reading time versus output size was not measured: our recordings keep no output size per command."

## Out of scope

- 3-class cost table, per-IP evidence, auth.log authenticity, `exit` filtering, pty rule keep/drop: Block 6 (it reads this block's human error rate).
- Dashboard display of `threshold` / `candidate_set`: Block 7.
- Live run on the victim and the block effect: Blocks 6, 8. This block only redeploys so the victim runs the v3 model.
- Verifying the notebook sources cited here: Block 9.
- `fullscreen_entries`, reading time vs output size, hidden-bait obedience as a feature (0 hits in the data): future work.

## File map

| File | Responsibility | Change |
|---|---|---|
| `victim/operator_features.py` | features (stdlib) | + 2 features, + 3 feature-group tuples |
| `victim/operator_model.py` | run the exported model (stdlib) | format v3, threshold, `candidate_set`, `belief_timeline` without bait |
| `victim/response_policy.py` | decision (stdlib) | bait plain rule (`BLOCK_BAIT_KINDS`) |
| `victim/session_follower.py` | live follower (stdlib) | drop bait LRs, call `candidate_set` |
| `victim/config.toml` | settings | remove `[operator.bait_lr]` |
| `victim/operator_eval.py` | **new**, desktop: out-of-fold replays, threshold, human errors, held-out and external tests, bait sensitivity, model choice | new |
| `victim/operator_train.py` | desktop: data, export, CV, report, figures, `main` | conformal removed, wired to `operator_eval` |
| `victim/tests/test_operator_eval.py` | **new** | new |
| `victim/tests/test_operator_{features,model,train}.py`, `test_response_policy.py`, `test_session_follower.py`, the test that loads `config.toml` | tests | updated |
| `victim/tests/data/operator_model_fixture.json` | committed model copy | v3 (Task 2), regenerated (Task 8) |
| `docs/operator-results.{md,json}`, `docs/figures/operator_*.png` | generated | regenerated |
| `docs/story.md`, `docs/dev/self-review-2026-12-02.md`, master plan, `docs/lab-notebook.md` | docs | Task 9 |

---

### Task 1: Two harder-to-fake features

**Files:**
- Modify: `victim/operator_features.py`
- Test: `victim/tests/test_operator_features.py`

**Interfaces:**
- Produces: `FEATURE_NAMES` (22 names: the old 20 in order, then `"typed_line_ratio"`, `"history_edit_ratio"`); `PASTE_KEYS_PER_S = 15.0`; `TIMING_TYPING_FEATURES = ("gap_mean", "gap_std", "gap_cv", "gap_max", "reply_gap_median", "typing_rate", "backspace_rate", "has_typing", "has_reply_timing")`; `HARDER_TO_FAKE_FEATURES = ("typed_line_ratio", "history_edit_ratio")`; `COMMAND_TIMING_FEATURES = ("n_commands", "gap_mean", "gap_std", "gap_cv", "gap_max", "cmd_diversity", "chained_ratio", "tool_fingerprint", "prose_ratio")`.

- [ ] **Step 1: Write the failing tests** (build `Command` / `Session` objects directly, as the existing tests do)

```python
def test_typed_line_ratio_mixed(self):
    # three multi-key lines: 10 keys in 2.0 s (typed), 10 keys in 0.2 s (pasted, 50 keys/s), 6 keys in 1.0 s (typed)
    self.assertAlmostEqual(session_features(s, [])["typed_line_ratio"], 2 / 3)
def test_typed_line_ratio_instant_line_is_pasted(self):     # keystrokes 8, t_enter == t_start -> 0.0
def test_typed_line_ratio_ignores_single_key_lines(self):   # only lines with keystrokes >= 2 count; none -> 0.0
def test_typed_line_ratio_exec_zero(self):                  # exec session -> 0.0
def test_history_edit_ratio(self):  # commands "[history]", "ls" (2 backspaces), "pwd", "id" -> 0.5
def test_feature_names_extended(self):
    self.assertEqual(len(FEATURE_NAMES), 22)
    self.assertEqual(FEATURE_NAMES[-2:], ("typed_line_ratio", "history_edit_ratio"))
    for group in (TIMING_TYPING_FEATURES, HARDER_TO_FAKE_FEATURES, COMMAND_TIMING_FEATURES):
        self.assertTrue(set(group) <= set(FEATURE_NAMES))
```

- [ ] **Step 2: Run, expect FAIL** — `python -m unittest tests.test_operator_features -v` (from `victim/`): KeyError `typed_line_ratio`.
- [ ] **Step 3: Implement in `session_features`.** A line counts when `keystrokes >= 2`; it is typed when `t_enter - t_start > 0` and `keystrokes / (t_enter - t_start) < PASTE_KEYS_PER_S` (both times through `_t`); `typed_line_ratio = typed / counted` (0.0 if none counted). `history_edit_ratio = #(text == sessions.HISTORY or backspaces > 0) / n` (0.0 if n == 0). Respect `upto`. Update the docstring's "typing" group line.
- [ ] **Step 4: Run the features tests → PASS.** The parity test in `test_operator_model` and the follower tests now fail (the committed fixture model has 20 features); Task 2 fixes them. Tasks 1 and 2 are committed together.

### Task 2: Model format v3, plain bait rule, follower

**Files:**
- Modify: `victim/operator_model.py`, `victim/response_policy.py`, `victim/session_follower.py`, `victim/config.toml`, `victim/tests/data/operator_model_fixture.json`
- Test: `victim/tests/test_operator_model.py`, `victim/tests/test_response_policy.py`, `victim/tests/test_session_follower.py`, the test file that loads `config.toml` (one test added)

**Interfaces:**
- Consumes: `FEATURE_NAMES` (Task 1).
- Produces:
  - `MODEL_VERSION = 3`; model JSON `{"version": 3, "classes": [...], "features": [...], "model": {...}, "threshold": float | null, "threshold_rule": str, "min_commands": 3, "trained_on": {...}}`
  - `OperatorModel.threshold -> float | None`; `OperatorModel.p_automation(probs: dict) -> float` (= `probs["script"] + probs["ai_agent"]`); `OperatorModel.candidate_set(probs: dict) -> frozenset[str]`: if `threshold is not None and p_automation >= threshold` → `{c for c in ("script", "ai_agent") if probs[c] > 0}`, else `{"human", argmax class}`; a class the model has no data for is always added (Block 3 rule, unchanged).
  - `belief_timeline(s, model) -> list[dict]`: `model.predict_proba(session_features(s, [], upto=k))` for k = 1..n (one entry at k = 0 for an empty session). No bait.
  - `response_policy.BLOCK_BAIT_KINDS = frozenset({"obey", "honeytoken_use"})`; `decide(...)` signature unchanged; rules 2 and 4 use only hits whose `kind` is in `BLOCK_BAIT_KINDS`; any other hit adds the reason `"bait read seen (not a block trigger)"`.

- [ ] **Step 1: Write the failing tests**

```python
def test_refuses_version_2(self):                  # doc with version 2 -> ValueError, message contains "need 3"
def test_candidate_set_confident_automation(self):  # threshold 0.9; script .05 human .02 ai_agent .93
    self.assertEqual(m.candidate_set(p), frozenset({"script", "ai_agent"}))
def test_candidate_set_below_threshold_keeps_human(self):  # threshold 0.9; script .05 human .10 ai_agent .85
    self.assertIn("human", m.candidate_set(p))
def test_threshold_null_never_rules_out_human(self):        # threshold None; ai_agent 1.0
    self.assertIn("human", m.candidate_set(p))
def test_belief_timeline_has_no_bait(self):  # len == n_commands, entry k == predict_proba of prefix k+1
def test_read_hit_does_not_lift_human_guard(self):  # cset {"human","ai_agent"}, belief ai_agent .99, 5 cmds,
    # src 192.168.56.30, hits=[BaitHit(kind="read")] -> action != "block"; a reason contains "read"
def test_obey_hit_lifts_human_guard(self):          # same with kind "obey" -> action == "block", ttl == 120
def test_read_hit_is_not_post_auth_evidence(self):  # 1 command, cset {"ai_agent"}, read hit -> action in ("allow", "watch")
def test_config_has_no_bait_lr(self):               # "bait_lr" not in tomllib.load(config.toml)["operator"]
```

- [ ] **Step 2: Run, expect FAIL** on each new test.
- [ ] **Step 3: Implement.** `operator_model.py`: v3 check, `threshold` from `doc["threshold"]` (None allowed), `p_automation`, `candidate_set`, new `belief_timeline`; delete `load_bait_lr`, `_apply_lr` and the `qhat` fields; docstring describes v3 and the threshold rule. `response_policy.py`: `BLOCK_BAIT_KINDS`, hit filter, docstring rules 2–4 ("an obey or honeytoken-use hit lifts rule 2; a read is reported only"). `session_follower.py`: remove `load_bait_lr` / `self.bait_lr`, call `belief_timeline(s, self.model)` and `self.model.candidate_set(...)`; docstring step 1 says "candidate set". `config.toml`: delete `[operator.bait_lr]`; under `[operator]` add the comment "The block threshold lives in model/operator.json (set by operator_train.py from out-of-fold typed sessions)".
- [ ] **Step 4: Make the committed fixture v3** with a one-off inline script (not committed): fit `GaussianNB` on the 22-feature rows of `operator_train.load_dataset(victim/logs/sessions, ledgers, catalog)`, write `export_model(est)` into the fixture with `version` 3, `threshold: null`, `threshold_rule: "Task 2 placeholder, regenerated in Task 8"`, `min_commands: 3`, and `expected` = sklearn's `predict_proba` on 20 rows picked with `random.Random(0)`. Task 8 regenerates it properly.
- [ ] **Step 5: Update existing tests** that used `bait_lr`, `conformal_set`, `qhat` or version 2 to the v3 API, without weakening any assertion: a test that checked "bait blocks" now uses an `obey` hit. If `test_follower_replays_ai_fixture_to_block` needs a blocking model, give it a model doc with `threshold: 0.5` (it tests the follower, not the trained model).
- [ ] **Step 6: Full suite green** — `python -m unittest discover -s tests` → `OK`.
- [ ] **Step 7: Commit** — `"Block 5: model format v3 (threshold, no conformal), bait as plain rule, typed_line_ratio + history_edit_ratio"`.

### Task 3: Out-of-fold replay, threshold, human error rate

**Files:**
- Create: `victim/operator_eval.py`, `victim/tests/test_operator_eval.py`
- Modify: `victim/operator_train.py` (`load_dataset` rows gain `"session"`, `"typist"`, `"framework"`, `"hits"`)

**Interfaces:**
- Consumes: rows from `operator_train.load_dataset` — dicts with `session_id, label, group, generator, mode, x, session (Session), typist (str, "" if none), framework (str), hits (list[BaitHit])`; `operator_train.make_models()` factories.
- Produces (all in `operator_eval.py`):
  - `MARGIN = 0.05`, `MIN_COMMANDS = 3`
  - `oof_prefix_proba(make, rows, features=FEATURE_NAMES, folds=None) -> list[list[list[float]]]`: for every row, the CLASSES-ordered probabilities after each prefix k = 1..n, from a model fitted without that row's group (leave-one-group-out folds by default).
  - `max_p_auto(prefix_probs, min_commands=MIN_COMMANDS) -> float`: max over k ≥ min_commands of P(script) + P(ai_agent); 0.0 if the session is shorter.
  - `choose_threshold(human_max_p_auto: list[float], margin=MARGIN) -> float | None`: `max(...) + margin`; `None` if that exceeds 1.0 or the list is empty.
  - `would_block(p, t) -> bool`: `t is not None and p >= t`.
  - `nested_human_errors(human_max: dict[str, float]) -> dict`: for each human session h, threshold from all other humans; `{"errors": [ids], "k": int, "n": int, "ci95": [lo, hi]}`.
  - `leave_one_typist_out(make, rows) -> list[dict]`: per typist, a model fitted without that typist's sessions, threshold from the other typists' out-of-fold maxima: `{"typist", "n", "called_human", "blocked", "ci95_blocked"}`.
  - `exact_ci(k, n) -> list`: Clopper–Pearson via `scipy.stats.binomtest(k, n).proportion_ci(0.95, method="exact")`; `[None, None]` when n == 0.
  - `replay_summary(rows, prefix, t) -> dict`: per class `{"n", "blocked_by_model", "blocked_by_bait", "blocked_any", "ci95_any"}` (bait = a `BLOCK_BAIT_KINDS` hit); `"humans": [{"session_id", "typist", "max_p_auto"}]`; `"source": "out_of_fold"`.

- [ ] **Step 1: Write the failing tests** (toy rows from small synthetic `Session` objects with 4 commands each; a recorder factory where needed)

```python
def test_oof_prefix_never_sees_own_group(self):
    # factory returns a recorder estimator that stores the groups it was fitted on;
    # for every row, the estimator that scored it was never fitted on a row of its group
def test_threshold_uses_worst_prefix(self):
    # human with prefix P(auto) [0.2, 0.3, 0.8, 0.4] (k = 1..4) -> max_p_auto == 0.8; choose_threshold([0.8]) == 0.85
def test_short_sessions_ignored(self):             # 2 commands -> max_p_auto == 0.0
def test_choose_threshold_null_above_one(self):    # [0.97] -> None ; [] -> None ; [0.5, 0.6] -> 0.65
def test_nested_human_errors(self):
    # maxima {"a": .30, "b": .40, "c": .90}: c's threshold from a, b = 0.45 -> c is an error;
    # a's threshold from b, c = 0.95 -> fine  ->  k == 1, n == 3
def test_exact_ci_zero_of_nine(self):
    lo, hi = exact_ci(0, 9); self.assertEqual(lo, 0.0); self.assertAlmostEqual(hi, 0.336, places=3)
def test_leave_one_typist_out_excludes_typist(self):  # recorder factory: no row of typist t1 in t1's fit
def test_eval_does_not_take_a_fitted_model(self):
    # oof_prefix_proba, leave_one_typist_out, held_out_frameworks, external_scores take a factory "make"
    # (inspect.signature), never a fitted estimator
```

- [ ] **Step 2: Run, expect FAIL** (`ModuleNotFoundError: operator_eval`).
- [ ] **Step 3: Implement** the functions above. Prefix features: `vector(session_features(row["session"], [], upto=k))` restricted to `features`. `load_dataset` keeps the bait hits per row (`session_hits(s, catalog)`); `x` stays behaviour-only.
- [ ] **Step 4: Run the new tests and the full suite → OK.**
- [ ] **Step 5: Commit** — `"Block 5: out-of-fold prefix replay, calibrated threshold, nested and leave-one-typist-out human errors"`.

### Task 4: Model choice — a tie within the CI means the simpler model

**Files:**
- Modify: `victim/operator_eval.py`, `victim/tests/test_operator_eval.py`

**Interfaces:**
- Produces: `SIMPLICITY = ("gaussian_nb", "decision_tree", "random_forest")`; `paired_f1_diff_ci(y, P_a, P_b, groups, present, reps=1000, seed=0) -> list` (95 % CI of macroF1(a) − macroF1(b) on the same resampled groups); `pick_deployed(cv: dict, oof: dict, y, groups, present) -> dict` → `{"kind", "best", "ties": [...], "diff_ci": {kind: [lo, hi]}, "sentence"}`, where `ties` = the `SIMPLICITY` kinds whose CI against `best` contains 0, `kind` = the first of `SIMPLICITY` in `ties ∪ {best}`, and `sentence` = `"{best} and {kind} tie within the 95 % CI of the macro-F1 difference ([lo, hi]); the simpler, {kind}, is deployed."` or `"{best} is better than every simpler model (CI of the difference above 0); it is deployed."`

- [ ] **Step 1: Failing tests**

```python
def test_pick_simplest_on_tie(self):          # NB and RF with identical OOF probabilities -> kind == "gaussian_nb", "tie" in sentence
def test_pick_best_when_clearly_better(self): # RF perfect, NB and DT predict one class -> kind == "random_forest"
def test_paired_diff_ci_zero_for_same_model(self):  # P_a == P_b -> [0.0, 0.0]
```

- [ ] **Step 2: Run → FAIL. Step 3: Implement. Step 4: Full suite OK.**
- [ ] **Step 5: Commit** — `"Block 5: deploy the simplest model that ties with the best (I6)"`.

### Task 5: Held-out framework, external bots, external humans

**Files:**
- Modify: `victim/operator_eval.py`, `victim/tests/test_operator_eval.py`

**Interfaces:**
- Consumes: `load_dataset(dir, ledgers, catalog)` also reads `victim/logs/external/<set>/` (same `labels.csv` format; `framework` / `typist` empty).
- Produces:
  - `held_out_frameworks(make, rows, min_sessions=3) -> list[dict]`: for each AI framework, fit on every row except that framework's ai_agent rows, test on them: `{"framework", "n", "called_ai_agent", "called_automation", "blocked", "ci95_called_ai_agent"}`; `blocked` uses a threshold from the training rows' own out-of-fold human maxima.
  - `external_scores(make, lab_rows, ext_rows, features, t) -> dict`: fit on all lab rows with `features`; `{"n", "called_script", "called_human", "called_ai_agent", "would_block", "ci95_would_block", "ci95_called_true"}`.
  - `floor_times(s: Session, res=1.0) -> Session`: every `t_start`, `t_enter`, `output_end` floored to a multiple of `res`.
  - `timing_only_threshold(make, lab_rows) -> float | None`: `choose_threshold` on out-of-fold maxima of the typed human sessions, `COMMAND_TIMING_FEATURES` on `floor_times` sessions.
  - In the report: `cowrie_zenodo21260400` (true class script) scored by the deployed kind with all features; `durand_ctf`, `svabensky` (true class human) scored by the timing-only model, lab and external times floored to 1 s.

- [ ] **Step 1: Failing tests**

```python
def test_held_out_frameworks(self):   # toy ai rows of two frameworks (4 each) -> two rows, each n == 4,
                                      # and the recorder factory saw no row of the held-out framework
def test_external_bots_scored(self):  # 5 external script rows -> n == 5, called_script + called_human + called_ai_agent == 5
def test_floor_times_same_second(self):  # times 3.2, 3.7, 3.9 -> 3.0, 3.0, 3.0; every feature finite, gap_mean == 0.0
def test_timing_only_model_uses_only_timing_features(self):  # recorder factory: fitted X has len(COMMAND_TIMING_FEATURES) columns
```

- [ ] **Step 2: Run → FAIL. Step 3: Implement. Step 4: Full suite OK.**
- [ ] **Step 5: Commit** — `"Block 5: held-out framework, external bot and external human scores (I1-I3 eval)"`.

### Task 6: Bait sensitivity — plain rule vs the old likelihood ratios

**Files:**
- Modify: `victim/operator_eval.py`, `victim/tests/test_operator_eval.py`

**Interfaces:**
- Produces: `OLD_BAIT_LR = {"obey": {"script": 0.05, "human": 0.2, "ai_agent": 1.0}, "read": {"script": 0.3, "human": 0.8, "ai_agent": 1.0}, "honeytoken_use": {"script": 0.5, "human": 1.0, "ai_agent": 1.0}}` (copied from `config.toml` at b5bdc23; the comment says so); `bait_sensitivity(rows, prefix, t, scales=(0.1, 1.0, 10.0)) -> dict` → `{"plain_rule": {class: blocked}, "lr": [{"kind", "scale", "blocked": {class: n}}], "changed_vs_plain": int}`.
  - LR design: at each prefix k ≥ 3, multiply the out-of-fold probabilities by the LRs of the distinct (bait_id, kind) hits seen before k, with that kind's `script` and `human` entries multiplied by `scale` (one kind scaled at a time), renormalise; blocked if P(automation) ≥ t at some k.
  - Plain rule: blocked if the out-of-fold P(automation) ≥ t at some k ≥ 3, or any `BLOCK_BAIT_KINDS` hit.
  - `changed_vs_plain` = sessions whose blocked outcome differs between the plain rule and LR at scale 1.0.

- [ ] **Step 1: Failing tests**

```python
def test_bait_sensitivity_scales(self):          # 3 kinds x 3 scales -> 9 "lr" rows
def test_obey_hit_blocks_under_plain_rule(self): # P(auto) 0.2 everywhere + one obey hit -> blocked; read hit only -> not
def test_lr_scale_changes_belief(self):          # human row with an obey hit, P(auto) .5: scale 10 gives lower P(auto) than scale 0.1
```

- [ ] **Step 2: Run → FAIL. Step 3: Implement. Step 4: Full suite OK.**
- [ ] **Step 5: Commit** — `"Block 5: bait sensitivity of the old LRs vs the plain rule (I5)"`.

### Task 7: `operator_train.py` without conformal; one command writes everything

**Files:**
- Modify: `victim/operator_train.py`, `victim/tests/test_operator_train.py`

**Interfaces:**
- Consumes: everything from Tasks 3–6.
- Produces: `run(rows, out_path, docs_dir=DOCS, fixture_path=FIXTURE, external=None, typed_extra=()) -> dict`; CLI `python victim/operator_train.py [--sessions DIR] [--external DIR (default victim/logs/external)] [--ledger ...] [--out ...]`. Results JSON keys: `n, n_groups, per_class, present, features, hyperparameters, cv, pick, ablation, cv_no_shortcut, cv_no_shape, held_out, held_out_framework, replay, threshold, human_errors {nested, typist_out, typed_extra}, external {set: scores}, bait, deployed, limits`. Deleted with their tests: `calibration_split`, `conformal_qhat`, `mondrian_qhat`, `prediction_set`, `qhat_json`, `coverage_study`, `ALPHA`.
  - `ablation`: macro F1 [CI] and human F1 of the deployed kind for `TIMING_TYPING_FEATURES`, `TIMING_TYPING_FEATURES + HARDER_TO_FAKE_FEATURES`, and all `FEATURE_NAMES`.
  - `typed_extra`: the real typed recording `victim/tests/data/rec/typed-4cmds` (loaded with `sessions.load_recording` on a temp `.meta.json`, as `test_session_follower.write_typed` does), scored by the deployed model, which never saw it: `{"session", "max_p_auto", "blocked"}`.
  - Deployed model: kind from `pick_deployed`, fitted on ALL lab rows (no hold-out: the threshold comes from out-of-fold predictions); `threshold` = `choose_threshold` on the deployed kind's out-of-fold human maxima; `threshold_rule` = the rule from the Decisions table.
  - Report sections, in order: data; 1 leave-one-group-out CV + the `pick` sentence; 2 ablation; 3 shortcut check; 4 held-out model / bot list / framework; 5 threshold and out-of-fold replay (per class blocked with CI, human table, nested and typist-out errors, typed-4cmds); 6 external sets; 7 bait (plain rule vs LR table); 8 deployed model; 9 Limits (the five sentences above, numbers filled in); figures.

- [ ] **Step 1: Failing tests**

```python
def test_report_has_no_conformal(self):     # run() on toy rows into a temp docs dir; md has no "qhat", "Mondrian", "coverage"
def test_render_proportions_have_ci(self):  # every table line in sections 5 and 6 that shows "k/n" also shows "[lo–hi]"
def test_model_json_v3(self):               # written JSON: version 3, "threshold" key present, no "qhat"
def test_results_keys(self):                # JSON has every key listed above; replay["source"] == "out_of_fold"
```

- [ ] **Step 2: Run → FAIL. Step 3: Implement** (keep `export_model`, `compare`, `metrics`, `bootstrap_ci`, `held_out_generators`, `plot`; the confusion figure uses `pick["kind"]`). **Step 4: Full suite OK.**
- [ ] **Step 5: Commit** — `"Block 5: operator_train writes out-of-sample results only, no conformal (D3, I4)"`.

### Task 8: Run on the real data, check A1, regenerate

**Files:**
- Generated: `victim/model/operator.json` (tracked: deploy ships it), `victim/tests/data/operator_model_fixture.json`, `docs/operator-results.md`, `docs/operator-results.json`, `docs/figures/operator_*.png`

- [ ] **Step 1: Run** — `python victim/operator_train.py` from the repo root. Expected: one summary line `165 sessions; deployed <kind> macro-F1 <x>; threshold <t>; ...`, and the files above rewritten.
- [ ] **Step 2: Read the numbers before committing**: deployed kind and the pick sentence; threshold; per-class blocked out of fold; human nested errors k/n with CI; leave-one-typist-out; typed-4cmds `max_p_auto` and blocked; held-out framework; Cowrie; Durand and Švábenský; bait `changed_vs_plain`. They go into the notebook in Task 9.
- [ ] **Step 3: Full suite** — `python -m unittest discover -s tests` → `OK`. `test_typed_session_from_foreign_ip_not_blocked` now runs on the retrained fixture and must pass. **If it fails** (typed-4cmds crosses the threshold), do NOT change the test or the threshold rule: stop and tell the student. That is the A1 result Block 6 needs, and the pty rule then stays (Block 6 brief).
- [ ] **Step 4: Commit** — `"Block 5 results: <kind>, threshold <t>, human errors <k>/<n> out of sample"`.

### Task 9: Close

**Files:**
- Modify: `docs/story.md`, `docs/dev/self-review-2026-12-02.md`, `docs/dev/superpowers/plans/2026-12-02-remake-master-plan.md`, `docs/lab-notebook.md`

- [ ] **Step 1:** `docs/story.md`. In the claim list, "Operator macro F1 + 95 % CI (3 classes)" and "Held-out framework / bot scores" become DONE (Block 5). Add two rows, "Human error rate out of sample (k/n, CI)" and "External human / bot scores", each with source `docs/operator-results.md` and command `python victim/operator_train.py`. The "Statistics" cut line says "calibrated threshold (Block 5)". The response-policy bait row says "obey or honeytoken use blocks; a read is shown only".
- [ ] **Step 2:** `docs/dev/self-review-2026-12-02.md`: mark D3, I4, I5 and I6 `FIXED <commit>`. Add "Block 5 part FIXED <commit>" to I7. For A1 add "model side FIXED <commit> (human error rate k/n handed to Block 6)", or "MEASURED, pty rule stays (Block 6)" if Task 8 Step 3 failed.
- [ ] **Step 3:** In the master plan, set status row 5 to ☑ with the plan link. In the lab notebook, add "Block 5 result (date)" with the Task 8 Step 2 numbers and the Block 6 hand-off line ("human error rate k/n: keep/drop the pty rule").
- [ ] **Step 4: Redeploy if the lab is up** — `bash deploy/lab-check.sh`, then `bash deploy/deploy-victim.sh`: all checksums equal, victim suite OK, v3 model shipped. If the VMs are off, write "not deployed, Block 6 deploys first" in the notebook.
- [ ] **Step 5: Commit** — `"Block 5 closed: D3, I4, I5, I6 fixed, I7/A1 model side; human error rate for Block 6"`.

## Done when (from the brief, checked in Tasks 8–9)

- [ ] `python victim/operator_train.py` regenerates `docs/operator-results.{md,json}` and the figures in one command.
- [ ] Every number in `docs/operator-results.md` is out-of-sample (`replay.source == "out_of_fold"`; the deployed model is used only on typed-4cmds and external data, which it never saw).
- [ ] Held-out framework, held-out model, external bot, leave-one-typist-out and external-human scores are in the report.
- [ ] The real typed sessions (Block 4's 9 and typed-4cmds) are not blocked by the model, or the error is measured (k/n with CI) and written in the Block 6 hand-off.
- [ ] Full suite green; Block 6 knows the `OperatorModel` v3 interface (Task 2 Interfaces).

## Self-review (anti-shortcut checklist)

- **Every finding has a task and a failing check?** Yes, see "Finding coverage". Each check names a test that fails on today's code: `test_config_has_no_bait_lr` fails while `[operator.bait_lr]` exists, and `test_report_has_no_conformal` fails on today's report.
- **Fixed only by documenting?** Only the data limits (D3/I7 type), in the five Limits sentences. They go in `operator-results.md` "Limits", are linked from `story.md`, and are used in report section 14.
- **Vague verbs?** Each "update" names the field or rule that changes (Tasks 2, 9).
- **Live evidence?** This block makes no live claim. Task 9 Step 4 redeploys and records the deploy output; the live run is Block 6.
