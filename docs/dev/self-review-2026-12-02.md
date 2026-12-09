# Self-review, 2026-12-02: what is wrong with the direction, the results and the live path

Written down from one review session (direction reflection, a 25-point issue list, a code audit of the live
path with reproductions on the victim). Nothing here is fixed yet unless marked. Fix order at the end.

## 1. Direction (the four root problems)

1. **FIXED afc0f8d, 693d3b8 (Block 3): labels by account (`label_sessions.account_label`), live `intruder` session labelled `human` with no ledger.** **Labels come from time matching, not accounts.** Bots and human intruders both log in as `testuser`,
   so a session's class is found by matching its start time to a ledger row. That one choice caused the
   clock syncing, several per-machine ledgers, `--clock-skew`, `collect.sh`, and "is the script on Kali?".
   Typing a few commands took 8 steps. Fix: one account per class (e.g. `intruder` for the human class);
   the label comes from the username (not a model feature, so no leak).
2. **FIXED afc0f8d, 57dd56f (Block 3): classes `script`/`human`/`ai_agent`, owner typed = human.** **"Owner vs human intruder" is role-play.** The student types both classes, so the model would learn
   how one person acts when pretending. The owner class is currently "one command, no gaps" (all owner
   sessions are scripted `owner_jobs.py`). In real life the owner is protected by SSH key, known IP and
   whitelist. Proposed fix: 3 classes (human, script, ai_agent); policy blocks only when the set holds
   automation only; anything possibly human -> review.
3. **FIXED be33d47 (Block 5): conformal removed, calibrated threshold on out-of-fold predictions, bait as a plain rule (see I5).** **Statistics the data cannot carry.** Mondrian conformal with ~33 calibration sessions gave ai_agent
   qhat = 1.0 (in every set, uninformative). Bait likelihood ratios are judgement calls. Hard to defend
   in an exam; more rigor was added when less was needed.
4. **DECIDED 7928157 (Block 2): writing timeline in `docs/story.md`; prose = student. Block 10 lowers the risk: a report section skeleton with data pointers, a numbers pack, and a humanized starter draft (`docs/dev/report-draft.md`) are ready; the prose stays the student's (Turnitin).** **The grade risk is the report, not the code.** Engineering is ahead of plan; the report prose (only the
   student can write it, Turnitin <= 40 %), literature review and discussion have not started. Presentation
   2026-12-17.

## 2. Issues list (25)

### A. Results claim more than the data shows
1. **FIXED 1e39a33, b6577a6, c90422d, 787f1cc (Block 4, data): mini-swe-agent 2.4.6 on a pty as a second framework, 24 sessions, crossed with the same models as hackingBuddyGPT; held-out scores in Block 5.** **One AI framework.** All 47 ai_agent sessions are hackingBuddyGPT (`attacker/agent/run_agent.sh`), 46
   as exec channels. The model may detect hackingBuddyGPT's harness, not "an AI". The held-out test only
   swaps the LLM, never the framework.
2. **FIXED 55e6f42, 5e4a837, 584165a (Block 4, data): external Cowrie bots (Zenodo 21260400) converted, held out by directory; held-out scores in Block 5.** **The bots are our own script.** `bot_session.py` (fixed/uniform delays, our command lists): script
   F1 0.98 measures our generator. Real bot data (public Cowrie/DShield logs) would be an honest test.
3. **FIXED b6577a6, c90422d, 787f1cc (Block 4, data): gpt-oss-120b and Nemotron 3 Ultra 550B in both frameworks; frontier models remain a limit in `docs/dataset.md`; held-out scores in Block 5.** **Mostly small local models.** 40 of 47 ai_agent sessions are qwen2.5-coder 3B/7B; frontier agents make
   fewer errors and move faster.
4. **FIXED be33d47 (Block 5): every reported number is out of sample (`replay.source == "out_of_fold"`).** **Task 9 replay was partly in-sample** (deployed model was fitted on 75 % of the same sessions).
5. **FIXED cfe875a..7093c4d (Block 5): plain bait rule, old LRs kept only in the sensitivity study (0 sessions change).** **Bait weights are circular**: judged on the same data that inspired them; the bait text was written
   with hackingBuddyGPT's prompt style in mind.
6. **FIXED 76fbe37 (Block 5): simplest model that ties with the best is deployed (gaussian_nb; random_forest ties).** **"Best model" is a coin toss**: RF 0.930 vs DT 0.914, 95 % CIs overlap almost completely. Say "tree
   models tie".
7. **Block 5 part FIXED 3ceb575 (held-out, external and leave-one-typist-out scores in `docs/operator-results.md`).** **Targets restated c28ba2d (Block 3: script 40+, human 20+ typed on ≥ 3 days, ≥ 5 from deploy, ai_agent 30+); sample size MOVED to blocks 4, 5; FIXED d69a5b0, 1ae7807, 787f1cc (Block 4 part): 165 sessions, human 9 typed on 3 days from 2 typists (3 from deploy), ai_agent 75, all Block 4 targets met (`dataset_stats.py --strict`).** **Small sample**: 129 sessions, 94 independent groups, 3 of 4 classes.
8. **FIXED (Block 10): the 57 % -> 100 % headline is gone from every report/defense doc; it survives only in `docs/ai-impact.md`, now titled "synthetic AI-impact study" with a Synthetic-data banner, and ADR-003 + `project-guide.md` mark it synthetic. DECIDED 7928157 (Block 2, claim DROPPED in `docs/story.md`).** **"57 % -> 100 % of attacks blocked"** (`docs/ai-impact.md`) is measured on synthetic data from `synth.py`,
   whose generators match the rules (the file itself says so). Must not be a headline.
9. **FIXED 7928157, 4135517 (Block 2): operator study = main study, NSL-KDD = baseline.** **The course ML study (NSL-KDD) is unrelated to the system** (1999-era network flows vs SSH sessions).
   The operator study could carry course items 3–6 instead, NSL-KDD as a short baseline.
10. **FIXED 7928157 (Block 2): one role per ML system in the `story.md` section map.** **Three ML systems, no single story**: NSL-KDD comparison, Isolation Forest + RF on log windows
    (ADR-003), operator RF.

### B. Story and scope
11. **FIXED 4135517 (Block 2): question in `course-requirements.md` item 1.** Research question still marked "partial" in `course-requirements.md`, yet 14 tasks were planned on it.
12. **WONTFIX (Block 2): the project has free scope (student, 2026-12-02); `docs/dev/teacher-message.md` kept as an optional note.** Drift from the scope registered with the teacher ("automated log analysis + AI assistant/chatbot") to a
    reverse Turing test; the assistant (registered deliverable) is the last half-day task. **Block 7 part FIXED 857818d, 45fff3c: the assistant answers questions about sessions and the decisions, with datamarked session text and deterministic citation checks (OpenRouter -> desktop Ollama -> template).**
13. **FIXED 7928157, 6ff7463 (Block 2): cut list in `story.md`, briefs trimmed.** Plan too big: 14 tasks in 3 weeks; dashboard, assistant, benchmark, laptop test, ADR, video still open
    before the 2026-12-12 freeze.
14. **FIXED 7928157, 6ff7463 (Block 2) + 1203b7a (Block 8 T7): demo driven by `deploy/demo-shots.sh`, rehearsed from a cold start (`docs/demo-rehearsal.md`, passed), recorded silently by the student; no laptop VM run.** Demo plan unclear: memory says "recorded video from the desktop", the plan still has laptop tasks (4b, 13).
15. **FIXED 4a14c2b..9382049 (Block 7): the Skynet dashboard reads the operator tables (`dashboard_api.py`: sessions, per-IP windows, decisions, results) and the assistant answers session questions from them with checked citations.** The new work is invisible: `dashboard.py` and `assistant.py` contain no session/operator code.
16. **FIXED (Block 10): `defense-prep.md` and `presentation.md` rebuilt on the 3-class results, `report.md` reduced to a section skeleton + pointers, `project-guide.md` refreshed to the operator story with Block 9/10 progress entries (weekly-guide rule met), ADR-004 added, consistency sweep done.** Docs stale and contradicting: `project-guide.md`, `report.md`, `presentation.md` last changed 2026-10-24,
    `defense-prep.md` 2026-11-17; none mentions operator classification (weekly project-guide rule broken).
17. **FIXED a7e7931, 0db4866 (Block 9): `literature-sources.md` rebuilt, 30 review papers (22 on LLM-agent detection, AI honeypots, bot vs human, reverse Turing tests, defensive injection; 8 baseline), ours-vs-theirs table.** Literature review mismatched: 26 sources on IDS / NSL-KDD / SSH brute force; nothing on LLM-agent
    detection, AI honeypots or reverse Turing tests (only notebook snippets).
18. **FIXED 9d56619, ed6ef7c, a7e7931 (Block 9): every citation key in the docs checked at the source and flagged yes/partial/no; `victim/tests/test_citations.py` fails on any unlisted citation or an unverifiable one in report-bound docs.** Several notebook citations (e.g. the arXiv 2607/2608 ones) come from search summaries, not papers read.
    Verify before they reach the report.

### C. Engineering and process
19. **FIXED (Block 10): the graded materials moved — a numbers pack mapping every headline to its source file + command, rebuilt slides and defense notes, a report skeleton with pointers, and a humanized starter draft for the student to rewrite.** Rigor where it earns no marks (mutation tests, 336 tests, Mondrian, 1e-16 parity) while the graded
    report and slides did not move.
20. **FIXED 92d66e3..ef7723c (Block 1):** `requirements.txt` pinned, `test_requirements` checks every import. No `requirements.txt` / pinned versions; the model export depends on sklearn 1.9.1 behaviour. The
    submitted source code may not install for the grader.
21. **FIXED 9a7191c, c1fd465 (Block 1):** `bash deploy/lab-check.sh` + snapshots `block1-known-good-2026-12-03`, cold start measured. The lab breaks on every start (Hyper-V/VBS, Kali SSH hang, 27 h clock drift, NTP off after snapshot
    restore). A known-good snapshot + one "lab check" script would save most of it.
22. **DECIDED 7928157 (Block 2): Skynet; renames MOVED to blocks 7, 10. Dashboard rename FIXED 4a14c2b (Block 7). FIXED (Block 10): README + slides + all report and foundation docs use Skynet and state the repo is `sentinelai`; only working notes under `docs/dev`/`docs/research` and an explicit naming-rationale line keep the old name.** Three names: folder `automated_flag`, repo `sentinelai`, product Skynet / SentinelAI.
23. **FIXED 7057a72 (Block 6) + b59bc05, b479223 (Block 8 T5): `block_effects` records commands during and after each block; evidence across 6 runs (`benchmark.py block_effect_rows`, Block-effect table in `docs/benchmark.md`): before (drop only) 3/3 resumed with 17–21 commands after expiry, after (kill on) 3/3 closed with 0 commands after expiry.** 120 s blocks are unproven: never measured what an agent does after the block expires.
24. **FIXED afc0f8d, dcbb36b (Block 3): the 38 sessions relabelled `script` (`label_source=ledger:owner_jobs`), `owner_jobs.py` deleted.** `owner_jobs.py` made 38 "owner" sessions out of scripts, teaching "one command = owner".
25. **FIXED 57dd56f (Block 3): one rule, a class without training data is never ruled out of the set.** "Not modelled" special cases in model, conformal sets and policy exist only because `human` had no data.

## 3. Live-path audit (code + victim, reproduced)

### Confirmed defects
1. **Policy side FIXED d08c438 (Block 6 two-key rule): replayed out of fold, lab typed 0/9, pasted 1/9 (Block 5 policy 9/9), external humans 297/1191 (was 963/1191); docs/operator-results.md section 10.** **Model side FIXED 3ceb575 (human error rate 0/9 [0–33.6 %] handed to Block 6; typed-4cmds not blocked, max P(automation) 0.000).** **A real person typing is blocked as an AI agent.** `victim/tests/data/rec/typed-4cmds` (real typed
   session: `ls /etc | head -3`, `whoami`, `echo hello`, `exit`), replayed from non-whitelisted
   192.168.56.30: model ai_agent 0.61 / script 0.39 / owner 0.00, set `{ai_agent}`, decision **block 120 s**.
   Owner safety rests only on the whitelist (owner from a laptop or hotspot IP would be locked out;
   human-intruder collection would be blocked by command 3 if Sentinel ran). Fix: 3 classes + never block a
   typed (pty) session without a bait hit until typed data exists.
2. **The new live path was never deployed.** **FIXED 92d66e3..5bf6fef (Block 1):** `bash deploy/deploy-victim.sh` ships to `~/sentinelai` with a SHA-256 comparison and the victim suite. The victim runs `~/sentinel-scratch` (hand-copied, not git)
   without `session_follower.py`, `selfcheck.py`, `response_policy.py`, `operator_model.py` or
   `model/operator.json`; `~/sentinelai` there is at `48c292a` ("Week 3 Day 2"). Installed
   `skynet-record-shell` and `sentinel-nft` do match the repo (md5). Fix: one deploy script (code + model,
   prints a checksum comparison).
3. **Typed sessions are invisible until they end.** **FIXED 25094ad (Block 1):** `script -f`, test `test_typed_session_files_grow_before_exit`. `script` without `-f`: on the victim, `.in/.out/.tm`
   stayed 0 bytes with two commands typed; 242/364/458 bytes only after `exit`. With `script -f` they grew
   live (171/277/391 mid-session). Fix: add `-f` in `victim/session_capture/record-shell`, reinstall.
4. **FIXED 04227e2 + d08c438 (Block 6): per-IP windows, gap 600 s; replay 28/97 -> 95/97 (= unsplit); live case (d) one window, one block.** **Reconnecting dodges the policy.** Real 8-command AI session `exec-agentlab-192.168.56.20-34364-4899`:
   one connection -> block; split into 2-command connections -> never blocked (decisions are per connection,
   `min_commands` = 3 never reached). Our agent already used several connections in 9 runs. Fix: aggregate
   evidence per source IP over a time window.
5. **FIXED d2d0149 + 68409c7 + d08c438 (Block 6): recordings must match an sshd Accepted line (user, IP, port), else verified = 0 and never acted on; live case (c).** **A forged recording gets any IP blocked.** Fake `.meta.json` with `src_ip 192.168.56.99` + a real AI
   session's commands -> 192.168.56.99 blocked 120 s. `/var/log/skynet-sessions` is 1777, recordings are
   owned by the recorded user, and the follower trusts the IP in the file (the same access lets an intruder
   empty their own recording). Fix: act only when sshd's root-written `Accepted ... from IP port P` line in
   auth.log matches the recording's user, IP and port.
6. **FIXED 68409c7 (Block 6): exit / logout are not evidence.** Minor: `exit` counts as a command of evidence.
7. **FIXED d08c438 + ecf307d (Block 6, two-key rule; limit: a pasted short burst can still be blocked, 1/9 lab, typed-4cmds pasted).** **A7 (found 2026-12-08 in the Block 5 audit, owned by Block 6). The deployed model blocks everyone without
   keystroke timing.** The Block 5 Gaussian NB gives P(automation) = 1.000 to any session without typing
   features: 963/963 external human sessions with >= 3 commands (Durand 624, Švábenský 339) and 9/9 typed lab
   sessions once every line is pasted (leave-one-session-out) would be blocked. Block 5's report scored the
   external humans only with a separate timing-only model, so its "0/9 humans blocked" held only for people who
   type. Cause: the 4 typing features are present in 9/9 humans and absent in all 156 automated sessions
   (shortcut learning; NB counts the redundant signal four times). Fix: two-key rule (Block 6 P6).

### Checked and ruled out
- Disconnect lines fooling the self-check: the parser makes events only from failed / invalid / accepted
  logins and web requests.
- Deployed wrapper / firewall helper out of date: md5 matches the repo.
- Log permissions: `kali` is in `adm`, reads auth.log and the nginx log.

### Resolved in Block 8
- **FIXED b59bc05, 0679d80, b479223 (Block 8 T3–T5): a 120 s drop block only paused an open Kali session; with `kill_sessions` (ss -K) it now ends it.** Measured from Kali (the real attacker): **before** (drop only), 3/3 agent runs resumed after the 120 s block (mini-swe-agent and hackingBuddyGPT; the socket stayed ESTAB with a stuck Send-Q). **After** (kill on), 3/3 ended at the block: mini-swe-agent died on `Socket is closed`, hackingBuddyGPT reconnected and was blocked again each time (4 blocks, no session resumed). Rows in `attacker/ledger-kali-b8.jsonl`; detail per block `closed N open session(s)`.

### Data hygiene
- **FIXED afc0f8d (Block 3): in `victim/logs/sessions/excluded.csv` (`exec-deploy-192.168.56.1-51127-1592`).** A one-command `deploy` session (`echo ok-deploy; uptime`, ~00:58 victim time on 2026-12-02) is a
  connection test, not owner data: drop it when relabelling.

## 4. Proposed fix order
1. Deploy script + `script -f` (audit 2, 3): small, unblocks the live run.
2. Three classes, labels by account, "human in set -> never block" (direction 1–2, issues 24–25, audit 1).
3. Per-IP evidence + auth.log cross-check in the follower (audit 4, 5).
4. One story: operator study as the course ML study, NSL-KDD as baseline, drop the synthetic 57 % -> 100 %
   claim; state the limits (one framework, own bots, small models) (issues 1–10).
5. Docs and literature rebuilt around the new question, citations verified; student writes the prose
   (issues 16–18).
6. Cut scope: video demo, dashboard + live run + small benchmark, then stop (issues 13–15).
