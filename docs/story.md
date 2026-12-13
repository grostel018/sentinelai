# Skynet — the story (Block 2, 2026-12-02)

The single place for the research question, the claims, the cuts, the demo and the writing dates. Every later block
builds toward this file. Outline only: the report prose is written by the student.

## Research question and aim

- **Question:** *Can an AI agent analysing SSH logs and sessions recognise who an intruder is (human, script or AI
  agent) and choose a response for each — blocking automated attackers and bait-touching humans automatically —
  without ever locking out the legitimate owner?*
- **Aim 1:** classify each SSH session as `human`, `script` or `ai_agent` from command timing, typing and command
  style; planted bait is a separate rule (a reverse Turing test: Skynet is the interrogator).
- **Aim 2:** turn that belief into a safe response (block / review / allow) and show on real lab data that it blocks
  automation and bait-touching intruders while no owner or human session without bait evidence is blocked.
- **Course frame:** free scope (student, 2026-12-02): the objective is to use AI in the project and make
  something good and impressive with it; no scope approval needed.
- **Why it matters:** AI agents now run intrusions; fail2ban and similar tools see only failed logins, not who is
  typing after login.
- **Closest work** (checked in Block 9, entries in `literature-sources.md`): N1 Palisade LLM Agent Honeypot (arXiv
  2410.13919: injections separate bots from agents, reply time (~1.7 s) separates agents from humans); N11 RIT thesis
  classifying Cowrie sessions by automation level (https://repository.rit.edu/theses/12605); N4 (arXiv 2607.26935)
  for why three classes beat a binary bot detector. Our difference: a live response that never blocks a human,
  tested in a closed lab where every label is known.

## Hero result

| Result | Value | Status |
|---|---|---|
| 3-class operator study: macro F1 with 95 % CI, per-class F1, ROC-AUC | — | TO PRODUCE (Block 5) |
| Held-out AI framework and held-out / external bot scores | — | TO PRODUCE (Block 5) |
| Unseen humans: leave-one-typist-out (lab) and external human sets (Švábenský 275 trainees, Durand CTF attackers) | — | TO PRODUCE (Blocks 4, 5) |
| Safety: owner and human sessions without a bait hit that were blocked, reported next to the measured human error rate (typed sessions predicted as automation) | target 0 of N | TO PRODUCE (Blocks 5, 6, 8) |
| AI agent runs blocked, with self-check ok | — | TO PRODUCE (Blocks 6, 8) |

## Response policy

| Who is typing | Evidence | Response |
|---|---|---|
| script or ai_agent | both keys confident: the full model AND the typing-free timing key (Block 6 two-key rule), on a recording matched to an sshd login, decided once per source-IP window | block automatically (short block, self-check, return check after expiry) |
| anyone | obeyed bait or used a honeytoken | block (the owner never touches bait); a bait read is shown only |
| human | model only, no bait hit | alert + review on the dashboard, assistant explains; no automatic block |
| failed-login attacks (brute force, slow guessing) | rules + log-window ML | block, as today |

- Limits of the policy (Block 6, `docs/operator-results.md` section 10):
  - a person who pastes every command can look like automation to both keys: 1 of 9 pasted typed lab sessions
    would be blocked (out of fold), and the pasted copy of typed-4cmds is blocked;
  - an agent that types with human rhythm keeps human in the set and reaches review, not block (only bait blocks it);
  - one NAT address shared by a person and an agent gets one verdict (sessions are joined per source IP);
  - the timing key's 0.9 was chosen with the pasted and external human numbers in view, so those two rows are a
    stress test, not a clean held-out test.

## Name

- **Skynet** in the report, slides, dashboard title and README (it is the name on the class schedule).
- Folder `automated_flag` and GitHub repo `sentinelai` keep their names; the README says so in one line.
- Renames in code and docs: Block 7 (dashboard) and Block 10 (README, docs).

## Section map

| Report section (course item) | Content | Source |
|---|---|---|
| Abstract (9) | question, method, hero numbers | this file + Block 10 numbers pack |
| Introduction (10) | problem, research question, why it matters | "Research question and aim" above |
| Literature review (11) | LLM-agent detection, AI honeypots, bot vs human sessions, IDS background | Block 9 `docs/literature-sources.md` |
| Experimental methods (12) | lab setup, capture, 3 classes and labels by account, features, DT/NB/KNN/RF, hyperparameters, CV; operator study = **main study** for course items 3–6; NSL-KDD (`ml_study/`) = short **baseline** subsection; ADR-003 log-window ML (Isolation Forest + RF) = **background** in the system description | Blocks 3, 4, 5; `docs/dataset.md`; `ml_study/results.md`; `docs/adr/ADR-003-ai-decisions.md` |
| Results (13) | operator metrics table + figures, held-out scores, policy outcome, fail2ban table, NSL-KDD baseline table | `docs/operator-results.md` (Block 5), `docs/benchmark.md` (Block 8), `ml_study/results.md` |
| Discussion (14) | ours vs literature, limits (lab data, own bots, few frameworks) | Block 9 comparison table; Block 5 held-out results |
| Conclusion (15) | answer to the question, limits, future work (decoy shell, real-world data) | this file + Blocks 5, 8 |
| References (16) | verified sources only | Block 9 |

## Claim list

| Claim | Status | Source file | Command |
|---|---|---|---|
| Operator macro F1 + 95 % CI (3 classes) | DONE (Block 5) | `docs/operator-results.md` | `python victim/operator_train.py` |
| Held-out framework / bot scores | DONE (Block 5) | `docs/operator-results.md` | `python victim/operator_train.py` |
| Human error rate out of sample (k/n, CI) | DONE (Block 5) | `docs/operator-results.md` | `python victim/operator_train.py` |
| External human / bot scores | DONE (Block 5) | `docs/operator-results.md` | `python victim/operator_train.py` |
| Dataset: 2 AI frameworks × 3 models, external bots and humans, 3 typed days (limits: [`docs/dataset.md` Limits](dataset.md#limits)) | DONE (Block 4) | `docs/dataset.md` | `python victim/dataset_stats.py --external victim/logs/external --strict` |
| Humans blocked by the live policy, replayed out of fold (two-key): lab typed 0/9, pasted 1/9, external no-keystroke Durand 256/839 and Švábenský 41/352 (Block 5 policy: 0/9, 9/9, 624/839, 339/352) | DONE (Block 6) | `docs/operator-results.md` section 10 | `python victim/operator_train.py` |
| Reconnecting does not dodge a block: split one-command connections 28/97 blocked per connection, 95/97 per merged IP window (= unsplit) | DONE (Block 6) | `docs/operator-results.md` section 10 | `python victim/operator_train.py` |
| 0 owner/human sessions blocked without bait | DONE (Block 8): 4/4 typed human sessions (intruder + deploy, both passes) reviewed, never blocked | `docs/benchmark.md` (Innocent sessions) | `python victim/benchmark.py --inputs victim/logs/benchmark/2026-12-09 --out docs/benchmark` |
| Skynet vs fail2ban on the same attacks | DONE (Block 8): fail2ban bans the burst, blind to the right-password bots/agent; Skynet blocks bots + agent, reviews humans | `docs/benchmark.md` (Attacks) | `python victim/benchmark.py --inputs victim/logs/benchmark/2026-12-09 --out docs/benchmark` |
| A block ends the open session: before 3/3 resumed after expiry, after 3/3 closed (0 commands after) | DONE (Block 8) | `docs/benchmark.md` (Block effect), `attacker/ledger-kali-b8.jsonl` | `python victim/benchmark.py --inputs victim/logs/benchmark/2026-12-09 --out docs/benchmark` |
| NSL-KDD model comparison (baseline) | KEEP | `ml_study/results.md` | `python ml_study/nsl_kdd_study.py` |
| "57 % → 100 % of attacks blocked" | DROPPED (I8): synthetic data from `victim/synth.py` whose generators match the rules; may appear only labelled "synthetic" | `docs/ai-impact.md` | `python victim/ai_impact.py` |
| "Random forest is the best model" | DROPPED (I6): RF 0.930 vs DT 0.914, CIs overlap → "tree models tie within CI" | `docs/operator-results.md` | `python victim/operator_train.py` |

## Cuts

**Keep**
- Blocks 3, 5, 6 in full (3 classes, out-of-sample results, safe policy + reconnect and forged-recording fixes).
- Dashboard core: session list, belief chart per command, bait hits, decision with reasons, self-check, replay mode.
- Assistant: "why was session X blocked?" with cited session/command/action ids; prompt-injection test.
- Demo video; U1 test from Kali (small); Blocks 9 and 10.

**Trim**
- Dashboard: no light/dark toggle, one replay speed, no generated Results tab (figures go in the slides).
- fail2ban benchmark: one small pass each on the same attack set.
- Block 4: own small second agent + stronger cloud models; at most 1 day on public bot data, else a stated limit.
- Statistics: calibrated threshold (Block 5); no mutation tests.

**Cut**
- Laptop VM test, Docker, CrowdSec, decoy shell.
- New work on NSL-KDD or the synthetic `ai_impact` evaluation (kept as they are).
- ADR-004 shrinks to one page.

## Demo plan

- **Option A: recorded video + live replay.**
- Video, recorded on the desktop by 12-12 (Block 8), silently (OBS; voice added later if wanted), driven by
  `bash deploy/demo-shots.sh` (`--dry-run` lists the commands); shots in order:
  1. lab check passes (`bash deploy/lab-check.sh`);
  2. AI agent attacks from Kali; the dashboard shows its belief rising per command;
  3. bait hit; block with reasons; self-check ok;
  4. a typed human session from a non-whitelisted IP → review, not blocked;
  5. a scripted bot session → blocked.
- Live on the laptop: dashboard in replay mode (no VMs) + the assistant answering "why was session X blocked?";
  offline fallback for the assistant (Block 7).
- If the laptop fails: play the video only.

## Writing timeline

The student writes; each section starts when its material exists.

| Section / step | Dates | Waits for |
|---|---|---|
| Introduction | 12-03 → 12-06 | this file |
| Literature review | 12-03 → 12-06 | Block 9 verified sources (as they arrive) |
| Experimental methods | 12-07 → 12-09 | Block 3 (classes, labels), first Block 5 run |
| Results | 12-10 → 12-12 | Block 5 rerun (12-08), Block 8 benchmark |
| Discussion | 12-10 → 12-12 | Block 9 "ours vs theirs" table |
| Abstract | 12-13 → 12-14 | Block 10 numbers pack |
| Conclusion | 12-13 → 12-14 | Block 10 numbers pack |
| References | 12-13 → 12-14 | Block 9 |
| Slides | 12-13 → 12-14 | Block 10 figure set, `docs/presentation.md` outline |
| Two rehearsals (video + live replay) | 12-15 → 12-16 | Block 8 video |
| Presentation | Thu 12-17 15:15 | — |
