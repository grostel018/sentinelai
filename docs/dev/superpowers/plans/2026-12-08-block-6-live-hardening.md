# Block 6 — Live response hardening: plan (revised after the Block 5 audit)

> Master plan: `2026-12-02-remake-master-plan.md` (Block 6). Findings: `docs/dev/self-review-2026-12-02.md`.
> Research: `docs/lab-notebook.md` "Block 6 research (2026-12-08)", "Block 5 audit at the start of Block 6",
> "Block 6 research, part 2: the methods behind each fix". Execute with superpowers:executing-plans, TDD, one
> commit per task, full suite (`cd victim && python -m unittest discover -s tests`; 516 at start) green at every
> commit. Victim code stays stdlib-only; training and evaluation code stays on the desktop.

**Goal:** the live path blocks automation, never blocks a person on the model alone (typing or not), cannot be
dodged by reconnecting, and cannot be steered by forged recordings. Every safety number is measured by
replaying the real `decide()` on out-of-fold probabilities, not by a stand-in.

## What the Block 5 audit found (2026-12-08)

- **Block 5 is reproducible and implemented as planned**: `python victim/operator_train.py` (5 min) rewrote the
  report and the model byte-identical (JSON: last-digit float noise only); suite 516 OK.
- **New finding A7 (owned here): the deployed model blocks every person who does not type.** Gaussian NB gives
  P(automation) = 1.000 to any session without keystroke timing: 963/963 external human sessions (Durand,
  Švábenský, ≥ 3 commands) and 9/9 typed lab sessions once their lines are pasted, both measured by the deployed
  model. Block 5 scored external humans only with a separate timing-only model, so "0/9 humans blocked" holds only
  for typists. Mechanism: NB over-confidence from four redundant typing features (Zadrozny & Elkan 2001;
  scikit-learn calibration guide) = a shortcut "no keystrokes = automation" (Geirhos et al. 2020).
- **Smaller:** the 4 bait features are always 0 (18 effective features; wording for Block 10); script 34/81 blocked
  = every script with ≥ 3 commands (the rest are capped by `min_commands`, so per-IP windows matter); no typed
  session from a non-whitelisted address exists yet (the live run makes one).

## Decisions (with the user, 2026-12-08)

| # | Decision | Method / source |
|---|---|---|
| P1 | **No separate pty rule.** It would free 7/25 AI pty sessions and all 21 pty bot scripts. A7 is fixed by P6 instead. | — |
| P2 | **Per-IP evidence: sessionize, then re-score the merged stream.** Sessions of one IP chain into a window while the gap from the window's last activity to the next session's start is ≤ `ip_window_gap_s = 600`. Merged commands in absolute time order are scored and decided once. | Inactivity-timeout sessionization (Catledge & Pitkow 1995); our reconnect gaps are ≤ 4.8 s (mean + 1.5 SD = 3.3 s), so 600 s is the evasion-cost choice = fail2ban's default `findtime` |
| P3 | **Authenticity fails closed.** Verified = a `logins` row (sshd `Accepted ... for <user> from <ip> port <port>`) with the recording's user, IP and port and `login_ts − 5 s ≤ started_epoch ≤ login_ts + 3600 s`. Unverified: stored, flagged, scored for display, never acted on, never merged. At startup the follower back-fills logins from the existing auth.log, so a restart does not orphan open sessions. | Log correlation on (user, client IP, client port) |
| P4 | **`exit`/`logout` are not evidence** for rule 4; model input unchanged. | — |
| P5 | **Honey error skipped** (no data to test it; future work). | — |
| P6 | **Two-key rule for blocking on the model alone.** Human is ruled out of the candidate set only if the full model's P(automation) ≥ 0.5 **and** a typing-free timing model's P(automation) ≥ 0.9 at the same prefix. Otherwise human stays in the set and rule 2 gives review. Bait still blocks anyone. Out of fold: lab blocked script 34 / human 0 / ai_agent 61 (was 63); pasted typed humans 3/9 (was 9/9); no-keystroke external humans 298/963 (was 963/963). 0.9 was picked with these numbers in view; the report says so. | Conjunctive (AND) decision fusion of two feature views (arXiv 2111.10484; cost-sensitive IDS fusion, Parikh & Chen 2008); review = reject option (Chow 1970; survey arXiv 2107.11277) |

## Finding -> task -> proof

| Finding | Task | Check that fails without the fix |
|---|---|---|
| A1 policy side + **A7** | T5, T6 | `test_two_key_keeps_human_when_timing_key_low` (unit); `test_pasted_human_replay_counts` (report numbers equal the measured ones); report section "Live policy replay" with typed, pasted and external humans through the real `decide()`; live typed run (T9) |
| A4 reconnect evasion | T3, T4, T6 | `test_split_connections_block_as_one_window` (8-command AI session `exec-agentlab-192.168.56.20-34364-4899` cut into 4 connections: old code never blocks); replay row "AI sessions split into 1-command connections: blocked per session vs per window" |
| A5 forged recording | T1, T2, T4 | `test_forged_meta_not_blocked` (no login row: old code blocks 192.168.56.99) + `test_verified_session_blocks` |
| A6 `exit` counted | T2 | `test_exit_is_not_evidence` (`[uname, id, exit]` from a foreign IP: old code reaches `min_commands`) |
| I23 code part | T7 | `test_expiry_check_records_return` (`block_effects` row) |
| 3-class policy | exists | `test_config_cost_table_complete` re-run |

## Out of scope

Dashboard display (Block 7 reads the new columns); U1 and the fail2ban benchmark (Block 8); retraining the full
model or changing its features (the full model is unchanged; only a second key is added); honey error (P5).

## Tasks

### T0 — Reproductions first (prove the old code fails)
In `victim/tests/test_session_follower.py`, with today's constructor (the follower reads logins from `conn`; no new
argument): `test_split_connections_block_as_one_window`, `test_forged_meta_not_blocked`, `test_exit_is_not_evidence`,
and `test_pasted_typed_session_is_reviewed_not_blocked` (typed-4cmds with its `.tm` rewritten so each line arrives as
one `I` chunk; foreign IP 192.168.56.30). Run on 1e47090, paste the failures into the notebook. Each passes after the
task that fixes it. If the pasted typed-4cmds is still blocked under P6 (its timing key ≥ 0.9), the test is NOT
weakened: it becomes an `expectedFailure` with the measured P(timing) in the message, and the case is listed in the
report's limits (P6 lowers, not removes, the risk: 3/9 pasted).

### T1 — Logins from auth.log (A5)
- `events.py`: `Event.src_port: Optional[int] = None`. `parser.py`: `_ACCEPTED` captures the port.
- `db.py`: `logins(id, ts_epoch REAL, user TEXT, src_ip TEXT, src_port INTEGER, UNIQUE(ts_epoch, user, src_ip, src_port))`; `insert_login(...)` (`INSERT OR IGNORE`); `find_login(conn, user, ip, port, started_epoch, before_s=5.0, after_s=3600.0)` → nearest row in the window or None.
- `sentinel.py`: `Pipeline.feed_event` inserts a login on `SSH_LOGIN_OK`; `backfill_logins(conn, path)` parses the whole auth log once at start (only Accepted lines) when `--sessions-dir` is set.
- Tests: port parsed; find window edges (−5 s, +3600 s), wrong user/ip/port → None; duplicate ignored; replayed line → one row; backfill of a 3-line log → 2 logins.

### T2 — Verification, evidence count, rule 6 (A5, A6)
- `session_follower.py`: `verified(conn, s) -> bool`; `EVIDENCE_SKIP = frozenset({"exit", "logout"})`; `evidence_commands(s) -> int`.
- `response_policy.py`: `decide(..., cfg, verified=True, set_reason="")`; rule 6 `if not verified: cap("watch", "rule 6: recording not matched to an sshd login (unverified), never acted on")`; `set_reason` (from P6) is appended to the reasons when not empty. Docstring rule list updated.
- Tests: unverified obey session → watch with the rule-6 reason; `test_rules_never_raise` over `verified`.

### T3 — Sessionization (A4)
- `session_follower.py`: `ip_windows(sessions, gap_s) -> list[list[Session]]`; `merge_window(group) -> Session` (`session_id = f"win-{ip}-{int(first.started_epoch)}"`, commands by absolute start time, re-indexed, times from the first start, `mode = "pty"` if any pty, `label=None`).
- Tests: 600 s chains, 601 s splits; IPs never merge; a split exec session merges back to the original command texts and times (lossless); one session merges to itself.

### T4 — Follower decides per window (A4, A5)
- Follower caches `meta → Session`; per poll it rebuilds the windows of every IP with a changed recording from verified sessions; per window: hits, both timelines, candidate set, `decide(..., n_commands=evidence_commands(merged), set_reason=...)`, store, act once per window id. Unverified recordings: stored with `verified = 0`, decision `watch`, never acted on. `act_window_s` applies to the window's last activity.
- `db.py`: `sessions.verified`, `sessions.window_id`, `actions.window_id`, `beliefs.p_timing`; tables `ip_windows(window_id PK, src_ip, start_epoch, end_epoch, n_sessions, n_commands, action, reasons, cset, updated_epoch)`, `window_beliefs(window_id, idx, script, human, ai_agent, p_timing, cset)`; `store_window`; `session_actions` keyed by `window_id` (fallback `session_id`); `_migrate` adds columns to old databases.
- `config.toml [operator.policy]`: `ip_window_gap_s = 600`. `sentinel.make_session_tick`: warn if no followed file is an auth log.
- Existing follower tests get a `login(...)` helper; new: `test_window_acts_once_across_polls`, `test_old_database_migrates`, `test_no_auth_log_means_nothing_acted_on`, `test_restart_backfill_verifies_open_session`.

### T5 — Two-key rule (A7, A1 policy side)
- `operator_features.py` (stdlib): `floor_times(s, res=1.0)` moves here from `operator_eval` (eval imports it).
- `operator_model.py`: `MODEL_VERSION = 4` (v3 refused with "retrain"); doc gains `"timing": {"features": COMMAND_TIMING_FEATURES, "model": {...gaussian_nb...}, "threshold": 0.9, "time_resolution": 1.0}`; `timing_proba(s, upto)`; `timing_timeline(s, model)`; `candidate_set(probs, p_timing=None) -> frozenset` and `explain_set(probs, p_timing) -> (frozenset, str)`: human ruled out only if `p_automation(probs) >= threshold and p_timing >= timing.threshold`; the reason names the key that kept human in.
- `operator_train.py`: fits and exports the timing NB on all lab rows with floored times; `TIMING_KEY = 0.9` with the decision sentence; fixture regenerated (`expected` rows for both models).
- Tests: `test_two_key_keeps_human_when_timing_key_low`, `test_two_key_rules_out_human_when_both_high`, `test_refuses_version_3`, `test_timing_parity_with_sklearn` (fixture `expected`), `test_floor_times_stdlib`.

### T6 — Live policy replay in the report (A1, A4, A7)
- `operator_eval.py`: `policy_replay(rows, oof_full, oof_timing, cfg) -> dict` runs the real `response_policy.decide` at every prefix with out-of-fold probabilities of both keys, the session's bait hits, a non-whitelisted IP and `verified=True`; a session counts as blocked if any prefix decides `block`. Rows: lab per class (Block 5 policy vs P6); typed humans; pasted typed humans (`paste_lines(s)`: `t_start = t_enter`, backspaces 0, history recalls replaced); external humans through the deployed policy (no keystrokes); typed-4cmds and its pasted copy; reconnect stress (every automation session ≥ 3 commands split into 1-command connections: blocked per connection vs per merged window). Every count k/n with an exact 95 % CI.
- `operator_train.py`: report section "10. Live policy replay (Block 6)" + a corrected section 6 row "external humans through the deployed policy". Results JSON key `policy_replay`. Regenerate with `python victim/operator_train.py`.
- Tests: `test_policy_replay_calls_decide` (patched `decide` is called per prefix), `test_paste_lines`, `test_split_replay_window_recovers` (toy), `test_render_policy_replay_has_ci`.

### T7 — Block effect record (I23 code part)
- `db.py`: `block_effects(action_id PK REFERENCES actions(id), ip, ttl, blocked_at, checked_epoch, commands_during, events_after_expiry, commands_after_expiry)`.
- `selfcheck.py`: `verify_expiry(ip, blocked_at, ttl, window_s=60.0)`; the follower queues it at `blocked_at + ttl + window_s` for real (non dry-run) blocks.
- Test: `test_expiry_check_records_return`.

### T8 — Docs
`docs/dev/self-review-2026-12-02.md`: add A7 (text from the audit, with numbers). `docs/story.md`: delete the "Stopgap"
bullet; policy row "script or ai_agent: both keys confident -> block"; limits: "a person who pastes every command can
look like automation to both keys: 3 of 9 pasted typed sessions would be blocked (out of fold)"; "an agent that types
with human rhythm reaches review, not block"; "one NAT address shared by a person and an agent gets one verdict".
Claims row: safety numbers from section 10.

### T9 — Deploy and live run
1. Start VMs; `bash deploy/lab-check.sh` green; `bash deploy/deploy-victim.sh` (checksums equal, victim suite green, v4 model shipped).
2. `bash deploy/sentinelctl.sh` restart (it already follows `/var/log/auth.log` with `--sessions-dir`).
3. Live cases with excerpts (sentinel output, `ip_windows` / `sessions` / `actions` / `block_effects` rows, `nft list set`) in the notebook: (a) AI agent run from Kali → block, self-check ok, `block_effects` row after 120 s; (b) the student types an `intruder` session from Kali (non-whitelisted) → never blocked; (c) forged `meta.json` (src_ip 192.168.56.99) + AI commands → `verified = 0`, no block; (d) AI agent reconnecting every 2 commands → one window, one block.

### T10 — Close
Self-review: A1 policy side, A4, A5, A6, A7, I23 code part `FIXED <commit>`; I23 evidence `MOVED to block 8`. Master
plan row 6 ☑ with link. Notebook "Block 6 result". Commit.

## Done-when

- [ ] T0's four reproductions fail on 1e47090 (output in the notebook) and pass now, or the pasted case is a recorded `expectedFailure` with its number.
- [ ] Report section 10 regenerated by `python victim/operator_train.py`: typed humans blocked 0/9; pasted, external and reconnect rows present with CIs.
- [ ] Full suite green; count in the notebook.
- [ ] Lab check and deploy pass; live cases (a)–(d) logged.

## Self-review (anti-shortcut checklist)

- Every finding has a task and a check that fails without it, including A7 found by this audit.
- Documented-only items are data limits (pasted humans 3/9, human-rhythm agents, shared NAT), each with its sentence and place (T8).
- No vague verbs: names, columns, constants and thresholds are listed; each threshold has its source (P2, P6).
- Live evidence is a Done-when item.
- Risks: P6's 0.9 was chosen with the stress numbers in view (stated in the report); moving actions to windows changes the existing follower tests (T4 lists them); the v4 format forces a redeploy (T9).
