# SentinelAI Remake — Master Plan (blocks)

> **For agentic workers:** this is a PROGRAM plan, not a task plan. Each block below is done in its own
> session. **No block session may write code before it has written and gotten approval for its own detailed
> plan** (protocol below). REQUIRED SUB-SKILLS inside a block: superpowers:brainstorming when the block has
> open decisions, then superpowers:writing-plans for the block plan, then superpowers:executing-plans or
> superpowers:subagent-driven-development to carry it out.

**Goal:** fix every finding in `docs/dev/self-review-2026-12-02.md` and land one coherent, defensible project
for the 2026-12-17 presentation: a live SSH "reverse Turing test" (human, script or AI agent?) that never
blocks a human, with honest results and a report the student writes.

**Architecture:** unchanged pipeline (capture -> sessions -> features -> model -> belief -> policy ->
responder/nft -> self-check -> dashboard/assistant), but three classes instead of four, labels from the
login account instead of time matching, per-IP evidence, a real deploy step, and one story around the
operator study.

**Spec:** `docs/dev/self-review-2026-12-02.md` (findings) + `docs/dev/superpowers/specs/2026-11-26-reverse-turing-test-design.md`
(original design; where they disagree, the self-review wins). Supersedes the open tasks of
`docs/dev/superpowers/plans/2026-11-26-reverse-turing-test.md`.

## Finding IDs used below

From `docs/dev/self-review-2026-12-02.md`: **D1–D4** = section 1 (direction), **I1–I25** = section 2 (issues,
numbered 1–25 across A/B/C), **A1–A6** = section 3 confirmed defects, **U1** = the unresolved block test,
**H1** = the data-hygiene note.

## Global Constraints

- Presentation **Thu 2026-12-17 15:15**. Feature freeze **Fri 2026-12-12**. Report + code + slides go to the
  course address after that.
- **The student writes all report prose** (Turnitin AI-detection must stay <= 40 %). Claude supplies data,
  tables, figures, verified sources, outlines and code — never submission-ready prose.
- **Web search before each major feature**, findings with links into `docs/lab-notebook.md` before coding
  (CLAUDE.md).
- Lab VMs and lab accounts are disposable decoys: no hardening for their sake. Keep the desktop firewall
  scope and the agent target lock.
- Victim code is **stdlib-only** (no sklearn/numpy there); victim runs **Python 3.14**, the desktop trains.
- Tests are `unittest` (`python -m unittest discover -s tests` from `victim/`); the full suite must stay
  green at every commit.
- Never commit secrets (`.env`, keys, `agentlab.pw`).
- **Proportion rule (I19):** a block spends effort where it changes the grade or the demo. Extra rigor
  (mutation tests, extra statistics) only when the block plan says why it pays.

## Review Focus (cross-block failure modes most likely to bite)

1. The owner, typing from an IP that is not whitelisted, gets blocked (A1). Every block touching the model
   or the policy carries a test that a real typed session is never blocked without a bait hit.
2. The class change (4 -> 3) breaks old fixtures, `labels.csv`, the model JSON or the dashboard silently.
   Block 3 owns a migration test; later blocks load only the new format.
3. The victim runs different code or a different model than the desktop tested (A2). Block 1's deploy
   check must pass before any live claim.
4. A demo step depends on the network or on clocks (I21, I14). Block 8 rehearses the full demo from a
   cold start.
5. A number in the slides or report has no generating script (I8). Block 10 keeps a table "claim -> file
   -> command".

---

## Block protocol (every block session, in this order)

1. **Read**: this master plan, `docs/dev/self-review-2026-12-02.md`, the block brief below, and the files it
   lists. Run the full test suite to see the starting state.
2. **Research**: web search the block's topics (CLAUDE.md rule); write findings with links into
   `docs/lab-notebook.md` under "Block N research (date)".
3. **Decide**: if the brief lists open decisions, use superpowers:brainstorming with the user to settle
   them. Record each decision in the block plan.
4. **Plan**: write `docs/dev/superpowers/plans/2026-12-XX-block-N-<slug>.md` with superpowers:writing-plans.
   It must:
   - list **every finding ID** of the block with the task that fixes it and the test/evidence that proves it,
   - name exact files, signatures, values and tests (no "TBD", no "handle edge cases"),
   - include the block's Done-when items as final verification steps,
   - state what is out of scope (and which block owns it).
5. **Stop and ask the user to approve the block plan.** No code before approval.
6. **Execute** the plan (TDD, small commits, full suite green).
7. **Close**: in `docs/dev/self-review-2026-12-02.md`, mark each fixed finding `FIXED <commit>` (or `MOVED to
   block N` / `WONTFIX: reason`); tick the block in the status table below; add a short result note to the
   lab notebook; commit.

**Anti-shortcut checklist** (the block plan's self-review must answer each):
- Does every finding ID have a task *and* a check that would fail if the fix were missing?
- Is any finding "fixed" only by documenting it? Allowed only for limits of the data (D3, I1–I7 type), and
  then the exact sentence and where it goes (report section, slide) are in the plan.
- Does any step say "update", "improve" or "handle" without saying exactly what changes?
- Is there live evidence where the brief asks for it (victim/Kali run, screenshot, log excerpt)?

## Status

| Block | Type | Title | Depends on | Target dates | Status |
|---|---|---|---|---|---|
| 1 | Lab & deploy | Lab foundation and deployment | — | 12-02 → 12-03 | ☑ [plan](2026-12-02-block-1-lab-deploy.md) |
| 2 | Story | Research question, scope and one story | — | 12-02 → 12-03 | ☑ [plan](2026-12-02-block-2-story.md) |
| 3 | Data | Three classes, labels by account | 2 (class decision) | 12-03 → 12-04 | ☑ [plan](2026-12-02-block-3-three-classes.md) |
| 4 | Data | Data diversity and collection | 1, 3 | 12-04 → 12-08 | ☑ [plan](2026-12-02-block-4-data-diversity.md) |
| 5 | Model | Model and evaluation remake | 3 (rerun after 4) | 12-04, rerun 12-08 | ☑ [plan](2026-12-06-block-5-model-eval.md) |
| 6 | Live code | Live response hardening | 1, 3, 5 | 12-05 → 12-07, done 12-08 | ☑ [plan](2026-12-08-block-6-live-hardening.md) |
| 7 | Product | Dashboard and assistant | 6 | 12-08 → 12-10 | ☑ [plan](2026-12-08-block-7-dashboard-assistant.md) |
| 8 | Evaluation | Benchmark, block effect and demo | 1, 6, 7 | 12-10 → 12-12 | ☑ [plan](2026-12-09-block-8-benchmark-demo.md) |
| 9 | Academic | Literature rebuild and citation check | 2 | 12-03 → 12-08 | ☑ [plan](2026-12-07-block-9-literature.md) |
| 10 | Academic | Docs refresh and report/slides support | 2, 5, 8, 9 | done 12-09 | ☑ [plan](2026-12-09-block-10-docs-refresh.md) |

Blocks 1 and 2 can start now, in parallel sessions (no shared files); Block 9 can start in parallel too,
reading Block 2's draft question. Block 3 starts once Block 2's class decision is made. The student's typed
human/owner sessions happen after Block 3 creates the accounts (target weekend 12-05 → 12-07).

---

## Block 1 — Lab foundation and deployment  *(type: lab & deploy)*

**Findings:** A2 (live path never deployed), A3 (`script` without `-f`), I20 (no pinned requirements),
I21 (lab breaks on every start).

**Goal:** one command deploys exactly the tested code + model to the victim and proves it; typed sessions
are recorded live; a one-command lab check tells whether the lab is ready; dependencies are pinned.

**In scope:**
- A desktop deploy command (`deploy/deploy-victim.sh` or `.ps1`): copies `victim/` code, `deploy/` scripts
  and `victim/model/operator.json` to one fixed path on the victim (replacing the hand-copied
  `~/sentinel-scratch` and the stale `~/sentinelai`), prints a per-file checksum comparison, and runs the
  victim test suite there.
- `victim/session_capture/record-shell`: `script -f` (flush); reinstall via `deploy/install-capture.sh`;
  a check that a typed session's files grow while it is open.
- `deploy/lab-check.sh` (desktop): VMs reachable, SSH to victim, Kali clock synced, victim clock vs desktop,
  nft table present, capture installed (wrapper md5), sentinel status, disk space; one line per check,
  non-zero exit on failure.
- Known-good VirtualBox snapshots of victim and Kali after this block (named, dated, listed in the notebook).
- `requirements.txt` (desktop: scikit-learn 1.9.1, numpy, matplotlib as installed) and a note that the
  victim needs only the stdlib.

**Out of scope:** any model or policy change (Blocks 5, 6).

**Decisions for the block plan:** deploy target path on the victim; delete or keep `~/sentinelai` and
`~/sentinel-scratch`; PowerShell or Git Bash for desktop scripts.

**Produces (for later blocks):** the deploy command and its checksum output; the lab-check command; the
victim path every later block uses.

**Done when:** lab-check passes from a cold start; deploy reports all checksums equal and the victim suite
green; a typed session's `.in/.out/.tm` grow mid-session on the victim; snapshots exist.

---

## Block 2 — Research question, scope and one story  *(type: story)*

**Findings:** D4 (report is the real risk), I8 (synthetic 57 % -> 100 % claim), I9 (NSL-KDD unrelated),
I10 (three ML systems), I11 (research question partial), I12 (drift from registered scope), I13 (plan too
big), I14 (demo plan unclear), I22 (three names).

**Goal:** one written research question, one hero result, one name, one demo plan, and an agreed cut list,
so every later block knows what it builds toward.

**In scope (documents and decisions with the user):**
- Final research question and aim (course item 1) in `docs/course-requirements.md`.
- Story map: the operator study as the main ML study (course items 3–6), NSL-KDD as a short baseline
  section, the ADR-003 log-window ML as background; the synthetic 57 % -> 100 % headline dropped or kept
  only with "synthetic" stated.
- Message to the teacher (drafted with the student, sent by the student) about the scope change, keeping
  the assistant as the explanation layer.
- One project name for report, slides, dashboard title and README.
- Demo decision: recorded video from the desktop (+ live fallback or not); laptop tasks removed or kept,
  explicitly.
- Cut list against the 12-12 freeze.
- Timeline for the student's report writing (sections, dates).

**Out of scope:** report prose (student), literature (Block 9), code.

**Decisions for the block plan (with the user):** research question wording; name; video vs live demo;
cuts; whether the 3-class change (D1/D2) is final (Block 3 needs this).

**Produces:** `docs/story.md` (question, hero result, section map, claim list, cuts, demo plan, writing
timeline); updated `docs/course-requirements.md` status; the class decision for Block 3.

**Done when:** `docs/story.md` exists and the user approved it; the teacher message is drafted; every later
block brief still matches it (this block edits the briefs here if not).

---

## Block 3 — Three classes, labels by account  *(type: data)*

**Findings:** D1 (time-matched labels), D2 (owner vs human role-play), I24 (scripted owner data), I25
("not modelled" special cases), H1 (test session 2026-12-02 ~00:58), I7 (class targets restated).

**Goal:** classes become `human`, `script`, `ai_agent`; a session's label comes from its login account;
existing data is migrated without loss; the "not modelled" code paths go away.

**In scope:**
- Victim accounts: one per class source (e.g. `intruder` for typed human sessions; `deploy` = owner, also
  labelled `human`; `testuser` = bots; `agentlab` = AI). Update `deploy/install-capture.sh`,
  `victim/session_capture/sshd-skynet.conf` Match list; bait renders for the new account.
- `CLASSES` in `victim/sessions.py` and every consumer: `operator_features`, `operator_model`,
  `operator_train`, `response_policy`, `config.toml` `[operator.cost]` / `[operator.bait_lr]`,
  `dataset_stats`, `label_sessions`, existing tests and fixtures.
- `label_sessions.py`: account-based labels for new data; time/ledger matching kept only for historical
  `testuser` sessions; a `label_source` column says which rule labelled each row.
- Migration of the 129 existing labels: the 38 scripted `owner_jobs` sessions (decision), drop H1's test
  session.
- Remove the "not modelled" special cases once every class has data, or keep one generic guard (decided in
  the plan).
- `docs/dataset.md` regenerated; per-class targets restated.
- `attacker/collect.sh` simplified or removed (plain `ssh intruder@192.168.56.10` from anywhere).

**Out of scope:** retraining (Block 5), policy rules (Block 6).

**Decisions for the block plan:** account names; label for `owner_jobs` sessions (benign automation:
`script`, excluded, or flagged); owner typed sessions count as `human` (D2 says yes).
Decided in Block 2: classes `human`, `script`, `ai_agent`; owner typed sessions = `human`.
**Label-leak check (added 2026-12-02):** the label now comes from the account, so the block plan must show no
feature can recover the account: no feature reads the username, home path, prompt text or account-specific bait
file names; a test fits a model on the account-dependent strings alone (or a shuffled-account control) and
shows it is no better than the prior, or names the leaking feature and removes it.

**Produces:** the new `CLASSES` tuple (exact value in the plan); `labels.csv` with `label_source`; a
migration test.

**Done when:** full suite green on the new classes; `labels.csv` regenerated with no lost session except H1
and the decided exclusions; a plain `ssh intruder@victim` session is labelled `human` with no ledger.

---

## Block 4 — Data diversity and collection  *(type: data)*

**Findings:** I1 (one AI framework), I2 (our own bots), I3 (mostly small models), I7 (sample size), and the
student's typed sessions (needed for A1's real fix).

**Goal:** the dataset can carry the claims Block 2 chose: at least two AI agent frameworks, at least one
external bot source, more capable models, and typed human sessions on ≥ 3 days.

**In scope:**
- A second AI agent harness (researched: another open-source pentest agent, or a minimal own agent loop on
  a pty instead of exec) run against `agentlab`; logged with a `framework` field. Block 2 cuts: a small own agent
  loop on a pty, or an open-source harness only if it runs within 1 day.
- External bot data: public SSH honeypot datasets with per-command timestamps (Cowrie/DShield style); a
  converter to our `Session` fixtures marked `source=external`; if none has usable timing, the reason is
  written down and the alternative chosen. Capped at 1 day (Block 2 cuts), else written down as a limit.
- More sessions from stronger cloud models via the existing OmniRoute/OpenRouter path.
- **External human data (added 2026-12-02, sources checked in the lab notebook "External human data, checked"):**
  convert Švábenský et al. (Zenodo 6670113: 275 trainees, ~21.7k timestamped commands) and the Durand et al.
  honeypot CTF dataset (GitHub mathis-durand/honeypot-based-ctf-dataset, CC0: human ethical hackers attacking
  honeypots, 1 s timestamps) into `Session` fixtures: label `human`, `source=external`,
  `label_source=external:<dataset>`, exec-style (command times only). Kept out of the main training set (they would
  teach "exec, no typing = human"); Block 5 uses them as held-out human tests. Capped at 1 day for both.
- **Two typists (added 2026-12-02, student's decision; CHANGED same day: one typist, the student alone — 1 more `intruder` + 2 more `deploy`, 6 typed sessions on ≥ 3 days; see the Block 4 plan):** the student (3 `intruder` + 2 `deploy` sessions on ≥ 3
  days) and one friend (3–5 `intruder` sessions), following `docs/lab/playbooks.md` (beginners are fine: the model
  learns keyboard rhythm, not attack skill); a `typist` id per session from the playbook's table. Many unseen humans
  come from the external sets, not from more typists. Block 4 restates the human targets in `dataset_stats.py`
  (now 20+ and ≥ 5 from deploy) to match.
- A short student collection guide for the new accounts.
- `framework` / `source` columns ready for held-out evaluation in Block 5.

**Out of scope:** model changes (Block 5).

**Decisions for the block plan:** which second framework; which external dataset; per-class targets and
dates.

**Produces:** new fixtures and `labels.csv` rows with `framework` / `source`; updated `docs/dataset.md`.

**Done when:** `docs/dataset.md` shows ≥ 2 AI frameworks, an external (or justified) bot source, typed human
sessions on ≥ 3 days (one typist since 2026-12-02: no friend available), the two external human sets converted (or the reason written down), and
class counts at the plan's targets.

---

## Block 5 — Model and evaluation remake  *(type: model)*

**Findings:** D3 (statistics the data cannot carry), I4 (in-sample replay), I5 (circular bait weights), I6
(best model is a tie), I7 (honest CIs), A1 (model side: typed sessions), and the generalisation checks for
I1–I3 (held-out framework, external bots).

**Goal:** a 3-class model whose reported numbers are out-of-sample, whose uncertainty statement is simple
enough to defend, and which is checked on unseen frameworks and bot sources.

**In scope:**
- `operator_train.py` on the new classes; the deployed model stated as "ties within CI" when it does.
- Mondrian conformal dropped (Block 2 cuts): plain split conformal or a calibrated threshold; no mutation tests.
- Replace Mondrian conformal with what the data supports (decision: plain split conformal, or no sets and a
  calibrated threshold); keep the `OperatorModel` API stable for Block 6 or state the new one.
- Every replay/evaluation from out-of-fold predictions, never the deployed model on its own training data.
- Bait weights: sensitivity analysis (decisions when each LR is ×0.1 / ×10) on held-out runs; report the
  range, not a point.
- Held-out-framework and external-bot scores as first-class results.
- **Human generalisation (added 2026-12-02):** ~~leave-one-typist-out~~ dropped 2026-12-02 (one typist only, no friend
  available; stated as a limit); a
  command-timing-only model (command gaps and style; typing and mode features left out, trained on the same lab
  data) tested on the external human sets (Švábenský, Durand): share of sessions it calls `human`, and share it
  would call automation with blocking confidence. Durand timestamps have 1 s resolution: compare at that resolution.
- **Human error rate (added 2026-12-02, for Block 6's pty rule):** on the real typed sessions (Block 4 + `typed-4cmds`),
  out-of-fold, report how many are predicted `ai_agent` or `script` with the confidence the policy would block on,
  and how many have `human` outside the prediction set. This number decides whether Block 6 keeps the pty rule.
- **Features (added 2026-12-02, research in the lab notebook "Features that are hard to fake"):** add
  `typed_line_ratio` (share of pty lines typed below 15 keys/s: humans mix typing and pasting, automation never
  types). Timing can be forged (Condrey 2026), so the block plan picks 1–2 of the harder-to-fake candidates
  (reading time vs output size; keyboard-typo near-duplicates; history_edit_ratio; fullscreen_entries;
  hidden-bait obedience as its own bait kind; at most 4–6 new features in total, small data overfits) and
  reports an ablation: macro F1 with timing/typing features only vs with the harder-to-fake ones.
- Regenerate `docs/operator-results.md/json` and figures; rerun after Block 4's data lands.

**Out of scope:** policy rules (Block 6), dashboard (Block 7).

**Decisions for the block plan:** uncertainty method; bait as likelihood ratio or as a plain rule; deployed
model kind.

**Produces:** `victim/model/operator.json` (new format version); the `OperatorModel` interface Block 6
uses; `docs/operator-results.*` with out-of-sample numbers only.

**Done when:** results regenerate with one command; every number is out-of-sample; held-out framework,
external-bot, leave-one-typist-out and external-human scores are present; the real typed sessions (Block 4 and `typed-4cmds`) are classified `human`, or
the error is measured and handed to Block 6.

---

## Block 6 — Live response hardening  *(type: live code)*

**Findings:** A1 (policy side: never block a possible human), A4 (reconnect evasion), A5 (forged
recordings), A6 (`exit` counted), I23 (block effect — code part), and the 3-class policy.

**Goal:** the live path blocks automation, never a human, cannot be dodged by reconnecting, and cannot be
steered by forged recording files.

**In scope:**
- `response_policy.py`: 3-class costs; `human` in the set -> never block on the model alone (alert + review); a
  bait or honeytoken hit blocks anyone; the whitelist rule stays (Block 2 response policy, `docs/story.md`).
- **pty rule is a stopgap (added 2026-12-02):** "a typed (pty) session without a bait hit is never blocked" stays
  only while Block 5's human error rate is unmeasured or above 0. If Block 5 measures 0 confident
  human -> automation errors on the real typed sessions, drop the pty rule and rely on "`human` in the set ->
  review" (so an AI agent cannot dodge a block just by asking for a pty). If it stays, the block plan adds a
  test that an AI agent session replayed as pty without bait is NOT blocked, and the report states this evasion
  as a limitation. Either way the safety result ("0 humans blocked") is reported next to Block 5's measured
  human error rate, not as a consequence of the rule alone.
- Per-source-IP evidence in `session_follower.py`: sessions of one IP within a window are judged together
  (decision: window, how beliefs combine).
- Recording authenticity: act only when auth.log has `Accepted ... for <user> from <ip> port <port>`
  matching the recording (the pipeline already parses SSH_LOGIN_OK events); unmatched recordings are stored
  and flagged, never acted on.
- Shell built-ins such as `exit` / `logout` excluded from command evidence.
- **Honey error (added 2026-12-02, optional):** one new bait kind in `deploy/bait/catalog.json`: a realistic fake error
  message that suggests a non-existent diagnostic command; running it counts as `obey` (an agent follows error hints,
  a person rarely does). Only if the block has time.
- The three audit reproductions as regression tests: `typed-4cmds` from a foreign IP, the split-connection
  AI run, the forged meta.

**Out of scope:** dashboard display (Block 7); measuring agents after unblock (Block 8).

**Decisions for the block plan:** per-IP window; how session beliefs combine (max, product, re-score the
merged session); behaviour when auth.log is unavailable.

**Produces:** the 3-class `decide(...)` signature; DB columns for per-IP evidence and the authenticity flag
(used by Block 7).

**Done when:** the three reproductions are tests that fail on the old code and pass now; full suite green;
Block 1's deploy check passes; a live run on the victim: one AI agent run blocked with self-check ok, one
typed human session from a non-whitelisted address never blocked, with log excerpts in the notebook.

---

## Block 7 — Dashboard and assistant  *(type: product)* ✓ DONE 2026-12-08 (9382049)

**Findings:** I15 (new work invisible), I12 (assistant = registered deliverable); old plan Tasks 11–12.

**Goal:** the demo shows the reverse Turing test: sessions with their belief per command, the evidence, the
decision and its reasons, the self-check; the assistant answers questions about a session with cited ids.

**In scope:** old Task 11 and Task 12 specs (`docs/design/dashboard-mockup.html`, JSON endpoints, HTML
escaping of session text, assistant citations, prompt-injection-as-data test), adapted to 3 classes and
Block 6's DB columns. Block 2 cuts: no theme toggle, one replay speed, no generated Results tab (figures go in
the slides); dashboard title `Skynet` (I22).

**Decisions taken with the student (2026-12-08, supersede the Block 2 dashboard cuts where they differ):**
- The demo in class is what counts; the project is registered as "intrusion detection + log analysis with an
  AI chatbot", so the page shows both. One page, title `Skynet`, three tabs + a chat panel:
  **Overview** (the existing IDS / log-analysis view: events, incidents, blocked IPs, kept, not replaced),
  **Sessions** (session list, belief per command, transcript, bait hits, decision + reasons, self-check,
  one-speed **Replay**), **Results** (back in scope: the five metrics per model with CIs, confusion matrix,
  the live-policy safety numbers, read only from `docs/operator-results.json` and `docs/figures/`, no
  hand-typed number), **Ask Skynet** (log questions as today + session questions with cited ids).
- **Two modes, same code:** live (desktop, polls the running victim DB; shown over Windows Remote Desktop
  via Tailscale if the class asks) and replay (laptop, a committed demo database, no VMs).
- **Chatbot backend chain** (laptop = 8 GB RAM, so no local model; class Wi-Fi works): hosted OpenRouter
  model -> the desktop's Ollama over Tailscale -> built-in template. Every answer shows which one answered.
  The desktop firewall rule for Tailscale -> 11434 is shown to the student, not applied by Claude.
- **Zero-setup path (R2 below):** `python victim/dashboard.py --demo` serves the committed demo DB with
  only the standard library (Python 3.11+, any OS), so the teacher can run the project without VMs.
- **Code tour** `docs/code-tour.md`: each thing on screen -> file and function, for questions in the defense.
- Still cut: theme toggle, replay speeds, live push (2 s polling stays), login screens, a live attack in
  class as the main path.

**Out of scope:** new model or policy features; README, packaging and the public-repo cleanup (Block 10).

**Done when:** the dashboard shows a replayed AI session's belief rising and the block with reasons
(screenshot in the notebook); the assistant answers "why was session X blocked?" citing session/cmd/action
ids; the injection test passes; the Results tab shows only numbers present in `operator-results.json`
(test); `python victim/dashboard.py --demo` works from a fresh clone with no pip install (checked in a
clean temporary copy); `docs/code-tour.md` links resolve.

---

## Block 8 — Benchmark, block effect and demo  *(type: evaluation)*

**Findings:** I23 (what a block achieves), U1 (does a block only pause an open session — test from Kali),
I14 (demo execution); old plan Task 13 (fail2ban comparison); Task 10's live done-when if Block 6 did not
close it.

**Goal:** honest evidence of what the system adds over fail2ban, what a 120 s block does to an agent, and a
demo that runs from a cold start.

**In scope:**
- U1 from Kali (Linux TCP retries) with a real agent and a plain session; decide whether a block must also
  end open sessions (e.g. `ss -K` via the root helper) and implement it if yes.
- fail2ban vs Skynet benchmark: one small pass each on the same attack set (Block 2 cuts), generated table,
  owner sessions in both.
- Agent behaviour after the block expires (retries? gives up?).
- Demo = Block 2 option A: recorded video from the desktop (shot list in `docs/story.md`) + live replay/assistant
  on the laptop; no laptop VM run. Cold-start rehearsal using Block 1's lab check.

**Out of scope:** new detection features.

**Done when:** `docs/benchmark.md` is generated by a script; U1 is answered with evidence; the demo video
(or live rehearsal log) exists and the rehearsal passed from a cold start.

---

## Block 9 — Literature rebuild and citation check  *(type: academic)*

**Findings:** I17 (literature mismatched), I18 (unverified citations).

**Goal:** a literature base that matches the research question, every source read and checked.

**In scope:** new themes — LLM-agent detection, AI/LLM honeypots, bot vs human session classification,
reverse Turing tests, prompt injection used defensively; verify every citation already in
`docs/lab-notebook.md` and `docs/literature-sources.md` (title, authors, year, venue, the exact claim) and
mark unverifiable ones; a "our result vs theirs" table for the discussion; 20–30 papers in total (course
item 2). Claude gathers and verifies; the student writes the review prose.

**Decisions for the block plan:** which existing NSL-KDD / IDS sources stay (baseline section) and which go.

**Done when:** `docs/literature-sources.md` is rebuilt with a verified flag per source; ≥ 20 sources, ≥ 8 on
the new themes; no citation in the repo docs is missing from the verified list.

---

## Block 10 — Docs refresh and report/slides support  *(type: academic)*

**Findings:** I16 (stale, contradicting docs), D4 (report), I19 (proportion: material for the student, not
prose); old plan Task 14 (ADR-004, freeze docs).

**Goal:** every repo doc tells the same current story; the student has every table, figure, number and
outline needed to write the report and build the slides.

**In scope:** `docs/project-guide.md` (weekly rule), `docs/defense-prep.md` (headline numbers from the new
results only), `docs/presentation.md` outline, `docs/report.md` reduced to a section skeleton with pointers
to data (no prose to copy), `docs/adr/ADR-004-operator-classification.md`, a numbers pack (claim -> file ->
generating command), the figure set, a README with the one name and how to run.

**Out of scope:** report prose and slide text (student).

**Done when:** `grep -nE '57 ?%|100 ?%' docs/defense-prep.md docs/presentation.md` finds no blocked-attacks
headline; `docs/ai-impact.md` (generated by `victim/ai_impact.py`) says 'synthetic data' in its first lines (I8);
README and slides use the name Skynet and say the repo is `sentinelai` (I22); no doc mentions dropped claims or old classes; every number in defense-prep and the slides
outline has a source line; ADR-004 is committed; the student confirms the pack is enough to write from.
**Plus (added 2026-12-08):** R1, R3–R7 below; Done when adds: a stranger can follow the README from a fresh
clone to the running demo and the test suite (checked in a clean temporary copy, not the working tree).

---

## Repo-readiness findings (added 2026-12-08, audit of the tree as if it were public)

The source code goes to the teacher, who may run it, and the repo may go public later. Audit results:

- **R1 No README, no LICENSE at the root (Block 10).** Add `README.md`: one paragraph on what Skynet is, a
  screenshot, **Quick start** (`python victim/dashboard.py --demo`, stdlib only), **Run the tests**
  (`cd victim && python -m unittest discover -s tests`; the sklearn tests skip without the desktop
  requirements), **Reproduce the results** (`pip install -r requirements.txt`, `python victim/operator_train.py`),
  **Full lab** (VMs, `deploy/lab-check.sh`, `deploy/deploy-victim.sh`; marked optional), layout, data
  sources, limits. Add `LICENSE` (MIT unless the student prefers otherwise).
- **R2 No path runs without the VMs (Block 7).** FIXED dd2a940, 384165a + demo DB rebuilt 9382049: the committed demo DB + `python victim/dashboard.py --demo` serve the dashboard, Results and chatbot from a fresh clone with no install.
  The demo DB is a filtered copy of the victim's DB: lab sessions only, no `logins`/`events` rows from the
  desktop or Tailscale addresses. `.gitignore` has `*.db`, so it needs an explicit `!` exception.
- **R3 Docs are scattered (Block 10).** 18 files at `docs/` top level mix results, the student's course
  tracking and Claude's working files. Target: `docs/README.md` index (start here: story, dataset, results,
  code tour, lab notebook); Claude process files (`docs/dev/superpowers/`, `docs/dev/agents/`, `self-review`,
  `week*-report`, `week3-brief`, `teacher-message`) move under `docs/dev/`; `CLAUDE.md` and
  `.claude/launch.json` stay (harmless) or move, the student decides.
- **R4 `.gitignore` (Block 10).** Secrets are covered (`.env`, keys, `*.pem`, `*.db`) and history is clean
  (no `.env`, `.pw`, key or `sk-or-` ever committed, checked 2026-12-08). Gaps: `.pytest_cache/` is only
  ignored by the global gitignore (add it to the repo's); the demo DB exception (R2); ignored
  `victim/model/sentinel_iforest.joblib` is optional at runtime (the pipeline turns that scorer off), so the
  README says how to rebuild it (`python victim/ml_train.py`).
- **R5 Before any public push (Block 10, student decides):** (a) **keep the repo private until grades are
  out**: Turnitin checks the web, so a public repo with `docs/report.md` drafts can raise the similarity
  score of the student's own report; (b) the friend's typed sessions under `victim/logs/sessions/` are
  another person's data: ask the friend or drop them from a public copy; (c) personal names (GitHub handle
  in `CLAUDE.md`, VM name `Rostelserver`) are fine for the teacher, a choice for public; (d) third-party data
  in `victim/logs/external/` is redistributable (Zenodo 21260400 and Švábenský CC BY 4.0, Durand CC0): add
  a `THIRD_PARTY.md` with attribution; (e) `letmein` and the bait passwords are deliberate lab-only decoys
  on a host-only network: the README says so.
- **R6 Stale demo scripts. FIXED c8ce44d (Block 8 T7):** `deploy/demo.py`, `demo.ps1`, `demo-config.toml` and the root
  `sentinel-demo.db` (pre-remake synthetic brute force) deleted; `docs/presentation.md` and `docs/report.md` now point at
  `python victim/dashboard.py --demo` and `bash deploy/demo-shots.sh`, so a reader finds one demo path.
- **R7 Submission package (Block 10).** The emailed code is `git archive` of the tagged commit (so ignored
  files, `.env` and local DBs never leak), plus the README quick start; checked by unzipping into an empty
  folder and running the quick start.

## Coverage check (every finding -> block)

| Finding | Block | Finding | Block | Finding | Block |
|---|---|---|---|---|---|
| D1 | 3 | I8 | 2 | I19 | global rule + 10 |
| D2 | 3 | I9 | 2 | I20 | 1 |
| D3 | 5 | I10 | 2 | I21 | 1 |
| D4 | 2, 10 | I11 | 2 | I22 | 2 |
| I1 | 4 (+5 eval) | I12 | 2, 7 | I23 | 6, 8 |
| I2 | 4 (+5 eval) | I13 | 2 | I24 | 3 |
| I3 | 4 (+5 eval) | I14 | 2, 8 | I25 | 3 |
| I4 | 5 | I15 | 7 | A1 | 5, 6 |
| I5 | 5 | I16 | 10 | A2 | 1 |
| I6 | 5 | I17 | 9 | A3 | 1 |
| I7 | 3, 4, 5 | I18 | 9 | A4, A5, A6 | 6 |
| | | | | U1 | 8 |
| R1, R3, R4, R5, R7 | 10 | R2 | 7 | R6 | 8, 10 |
| | | | | H1 | 3 |

---

## Kickoff prompt template (paste into a new session, replace N)

```
Block N of docs/dev/superpowers/plans/2026-12-02-remake-master-plan.md.
Follow the "Block protocol" in that file exactly. Read the master plan, docs/dev/self-review-2026-12-02.md,
the Block N brief and the files it names; run the test suite. Do the web research and write it into
docs/lab-notebook.md. If the brief lists open decisions, settle them with me first (brainstorming).
Then write the block plan with superpowers:writing-plans to
docs/dev/superpowers/plans/<today>-block-N-<slug>.md, covering every finding ID of the block with a task and a
check that would fail without the fix. Do not write any code until I approve that plan.
```
