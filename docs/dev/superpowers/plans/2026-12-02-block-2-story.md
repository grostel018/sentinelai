# Block 2 — Research Question, Scope and One Story Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** one written research question, one hero result, one name, one demo plan, an agreed cut list and a
report-writing timeline, written where every later block reads them, so Blocks 3–10 build toward the same story.

**Architecture:** documents only, no code. `docs/story.md` is the single source for the story;
`docs/course-requirements.md` points to it; `docs/dev/teacher-message.md` holds the scope-change message (English +
Turkish) that the student edits and sends; the Block 3–10 briefs in the master plan are edited to match.

**Tech Stack:** Markdown; Git Bash `grep` for the checks.

**Spec:** `docs/dev/superpowers/plans/2026-12-02-remake-master-plan.md` (Block 2 brief) + `docs/dev/self-review-2026-12-02.md`
(D4, I8–I14, I22). Research: `docs/lab-notebook.md`, "Block 2 research (2026-12-02)".

## Decisions (settled with the user, 2026-12-02)

| Decision | Choice | Why |
|---|---|---|
| Research question | *Can an AI agent analysing SSH logs and sessions recognise who an intruder is (human, script or AI agent) and choose a response for each — blocking automated attackers and bait-touching humans automatically — without ever locking out the legitimate owner?* | Keeps the original goal (catch every intruder type with AI) and adds the reverse Turing test; behaviour alone cannot separate owner from human intruder (D2, A1) |
| Response policy (the core claim) | script / ai_agent, model confident → block; anyone touching bait or a honeytoken → block; human with no bait hit → alert + review, no automatic block; failed-login attacks → rules + ML block as today | Every intruder type is caught; only "human, no other evidence" waits for a person |
| Classes (for Block 3) | `human`, `script`, `ai_agent`; the owner's typed sessions are labelled `human` | Follows from the question; D2 |
| Name | **Skynet** for report, slides, dashboard title and README; folder `automated_flag` and repo `sentinelai` keep their names, the README says so in one line | Name on the class schedule; "SentinelAI" is used by several real products (notebook) |
| Demo | **A: recorded video + live replay.** Video of a full live run recorded on the desktop (attack → belief rising → block → self-check); live on the laptop: dashboard in replay mode (no VMs) + the assistant answering "why was session X blocked?" | Live where safe, recorded where fragile (notebook research); drops the laptop-VM test |
| Cut list | Task 1, section "Cuts" (accepted by the user) | 10 build days left before the 12-12 freeze |
| Teacher message | drafted in English and Turkish; the student edits and sends it | I12; Claude never sends messages |
| Writing timeline | as proposed in the session (Task 1, "Writing timeline"); the user did not change it | D4: the report is the grade risk |

## Finding coverage

| Finding | Task | Check that fails without the fix |
|---|---|---|
| D4 report is the real risk | 1 | story.md "Writing timeline" has a dated row for each of the 8 report sections (Task 1 Step 3) |
| I8 synthetic 57 % → 100 % claim | 1, 3 | story.md claim list marks it `DROPPED` (Task 1 Step 3); Block 10 done-when gets the removal grep (Task 3 Step 2). Text removal MOVED to Block 10, which rewrites those docs anyway |
| I9 NSL-KDD unrelated | 1, 2 | story.md section map puts NSL-KDD in "baseline" only; course-requirements items 3–6 point to the operator study (Task 2 Step 2) |
| I10 three ML systems | 1 | story.md section map gives each ML system one role: main study / baseline / background (Task 1 Step 3) |
| I11 research question partial | 1, 2 | course-requirements item 1 is ✅ and contains the question (Task 2 Step 2) |
| I12 drift from registered scope | 4 | `docs/dev/teacher-message.md` has `## English` and `## Türkçe` (Task 4 Step 2); sending is the student's step, tracked in course-requirements |
| I13 plan too big | 1, 3 | story.md "Cuts" lists keep / trim / cut; Block 5, 7, 8 briefs carry the trims (Task 3 Step 2) |
| I14 demo plan unclear | 1, 3 | story.md "Demo plan" = video + replay; Block 8 brief has no laptop VM run (Task 3 Step 2) |
| I22 three names | 1, 3 | story.md "Name" = Skynet; Block 7 and 10 briefs carry the renames (Task 3 Step 2) |

Decisions are this block's product, so most fixes are documents by nature. The two text changes in other files (I8
claim removal, I22 renames) move to the blocks that own those files, each with a grep added to their done-when.

## Global Constraints

- **The student writes all report prose** (Turnitin AI ≤ 40 %). story.md is bullets and tables (claims, sources,
  dates), not paragraphs to copy; the teacher message is a draft the student rewrites in their own words.
- No code changes in this block; full suite stays green (desktop `Ran 368 tests ... OK (skipped=22)` at start).
- Never send any message; never commit secrets.

## Review Focus

1. **A later brief still contradicts the story** (e.g. Block 6 "human in set → never block" without the bait
   exception) → Task 3 edits it; Task 3 Step 2 greps each changed line.
2. **A number in story.md has no generating script** → every number names its file and command or is marked
   "TO PRODUCE (Block N)" (Task 1 Step 2).
3. **story.md reads like submittable prose** → bullets/tables only, no paragraph over two sentences (Task 1 Step 4).
4. **course-requirements still points items 3–6 at NSL-KDD** → Task 2.
5. **The teacher message promises cut work** → Task 4 Step 2 checks it against "Cuts".

---

### Task 1: `docs/story.md`

**Files:**
- Create: `docs/story.md`

- [ ] **Step 1: Write `docs/story.md` with exactly these nine `##` sections, in order**
  1. `## Research question and aim` — the question (verbatim from Decisions); aim in 2 bullets; why it matters
     (AI-agent intrusions); closest work: Palisade LLM Agent Honeypot (arXiv 2410.13919) and the 2026 RIT thesis,
     both "pending Block 9 verification".
  2. `## Hero result` — 3-class operator study (macro F1 with 95 % CI; held-out framework and held-out bot scores)
     + safety result "owner/human sessions blocked: 0 of N"; both TO PRODUCE (Blocks 5, 6/8).
  3. `## Response policy` — the 4-row table from Decisions.
  4. `## Name` — Skynet; folder/repo note.
  5. `## Section map` — table: report section (Abstract, Introduction, Literature review, Experimental methods,
     Results, Discussion, Conclusion, References = course items 9–16) → content → source file or block. Rows state:
     operator study = **main study** for course items 3–6; NSL-KDD (`ml_study/`) = **baseline** subsection;
     ADR-003 log-window ML (Isolation Forest + RF) = **background** in the system description.
  6. `## Claim list` — table: claim | status (`KEEP` / `DROPPED` / `TO PRODUCE`) | source file | command. Rows:
     operator macro F1 + CI (TO PRODUCE, Block 5, `python victim/operator_train.py`); held-out framework / bot
     scores (TO PRODUCE, Block 5); 0 humans blocked (TO PRODUCE, Blocks 6, 8); fail2ban comparison (TO PRODUCE,
     Block 8); NSL-KDD comparison (KEEP, `ml_study/results.md`, `python ml_study/nsl_kdd_study.py`); "57 % → 100 %
     of attacks blocked" (DROPPED: synthetic data from `synth.py`; may appear only labelled "synthetic", I8);
     "random forest is the best model" (DROPPED → "tree models tie within CI", I6).
  7. `## Cuts` — Keep: Blocks 3, 5, 6 in full; dashboard core (session list, belief chart per command, bait hits,
     decision + reasons, self-check, replay); assistant with cited ids + injection test; video; U1 small; Blocks 9,
     10. Trim: no theme toggle, one replay speed, no generated Results tab; fail2ban one small pass each; Block 4 =
     own small second agent + stronger cloud models + ≤ 1 day on public bot data; Mondrian conformal dropped, no
     mutation tests. Cut: laptop VM test, Docker, CrowdSec, decoy shell, new NSL-KDD or `ai_impact` work; ADR-004
     one page.
  8. `## Demo plan` — option A: video shot list in order (start lab, AI agent attacks, belief rises per command,
     bait hit, block, self-check ok, typed human session from a non-whitelisted IP → review, not blocked), recorded
     on the desktop by 12-12 (Block 8); live on the laptop: replay mode + assistant with offline fallback; if the
     laptop fails: play the video only.
  9. `## Writing timeline` — one row per report section (8 rows): dates, the block output it waits for.
     Introduction, Literature review 12-03→06 (Block 9); Experimental methods 12-07→09 (Blocks 3, 5); Results,
     Discussion 12-10→12 (Blocks 5 rerun, 8, 9 comparison table); Abstract, Conclusion, References 12-13→14 (Block
     10). Then non-section rows: slides 12-13→14; two rehearsals 12-15→16; presentation Thu 12-17 15:15.

- [ ] **Step 2: Every number in the file names its source**, or is marked "TO PRODUCE (Block N)".

- [ ] **Step 3: Verify**

Run: `grep -c '^## ' docs/story.md` → `9`
Run: `for s in Abstract Introduction "Literature review" "Experimental methods" Results Discussion Conclusion References; do printf '%s ' "$s"; grep -c "^| $s" docs/story.md; done` → each `2` (section map + timeline)
Run: `grep -n 'DROPPED' docs/story.md` → the 57 % → 100 % row and the "best model" row
Run: `grep -nE 'main study|baseline|background' docs/story.md` → the operator / NSL-KDD / ADR-003 rows

- [ ] **Step 4: Read the file once as the student would** — bullets and tables only, no paragraph over two
  sentences.

- [ ] **Step 5: Commit** — `git add docs/story.md && git commit -m "Block 2: story.md (question, policy, name, section map, claims, cuts, demo, timeline)"`

### Task 2: `docs/course-requirements.md`

**Files:**
- Modify: `docs/course-requirements.md` (items 1, 3–6, 8; "Work plan"; "Decisions still needed")

- [ ] **Step 1: Edit**
  - Item 1 → `[x]` ✅ with the question and a link to `story.md`.
  - Items 3–6 → `[ ]` 🟡 "moving to the operator study (Blocks 3–5): 3 classes human/script/ai_agent, DT/NB/KNN/RF;
    the NSL-KDD study stays as a baseline section (`ml_study/`)".
  - Item 8 → `[ ]` 🟡 "answer to the new question after Blocks 5, 6, 8".
  - "Work plan (priority order, for ~end of October)" → one line pointing to `story.md` "Writing timeline" and the
    master plan status table.
  - "Decisions still needed": remove "The assigned presentation date" (known: Thu 2026-12-17 15:15); add "The
    student sends the scope-change message (`docs/dev/teacher-message.md`)".

- [ ] **Step 2: Verify**

Run: `grep -n 'Can an AI agent analysing SSH logs' docs/course-requirements.md` → 1 line
Run: `grep -nE '^- \[ \] \*\*[3-6]\.' docs/course-requirements.md` → 4 lines
Run: `grep -n 'end of October' docs/course-requirements.md` → nothing
Run: `grep -n 'teacher-message.md' docs/course-requirements.md` → 1 line

- [ ] **Step 3: Commit** — `git commit -am "Block 2: course-requirements point to the new question and story (I11)"`

### Task 3: Later block briefs match the story

**Files:**
- Modify: `docs/dev/superpowers/plans/2026-12-02-remake-master-plan.md` (Block 3–10 briefs)

- [ ] **Step 1: Edit these brief lines**
  - Block 3 "Decisions": add "Decided in Block 2: classes `human`, `script`, `ai_agent`; owner typed sessions =
    `human`."
  - Block 4 "In scope": second framework = a small own agent loop on a pty (or an open-source harness if it runs
    within 1 day); external bot data capped at 1 day, else written down as a limit.
  - Block 5 "In scope": "Mondrian conformal dropped (Block 2 cuts): plain split conformal or a calibrated
    threshold; no mutation tests."
  - Block 6 "In scope" policy line → "`human` in the set → never block on the model alone (alert + review); a bait
    or honeytoken hit blocks anyone; a typed (pty) session without a bait hit is never blocked; the whitelist rule
    stays."
  - Block 7 "In scope": "Block 2 cuts: no theme toggle, one replay speed, no generated Results tab (figures go in
    the slides); dashboard title `Skynet` (I22)." Decisions: "LLM backend for the live replay on the laptop +
    offline fallback".
  - Block 8 "In scope": "demo = Block 2 option A: recorded video from the desktop + live replay/assistant on the
    laptop; no laptop VM run"; fail2ban "one small pass each".
  - Block 10 "Done when": add "`grep -nE '57 ?%|100 ?%' docs/defense-prep.md docs/presentation.md` finds no
    blocked-attacks headline; `docs/ai-impact.md` (generated by `victim/ai_impact.py`) says 'synthetic data' in
    its first lines (I8); README and slides use the name Skynet and say the repo is `sentinelai` (I22)."

- [ ] **Step 2: Verify** (file = the master plan)

Run: `grep -n 'Decided in Block 2' <file>` → Block 3 line
Run: `grep -n 'honeytoken hit blocks anyone' <file>` → Block 6 line
Run: `grep -n 'no theme toggle' <file>` → Block 7 line
Run: `grep -n 'Mondrian conformal dropped' <file>` → Block 5 line
Run: `grep -ni 'laptop' <file>` → only Block 7/8 replay lines and "no laptop VM run"
Run: `grep -n 'ai-impact.md.*synthetic' <file>` → Block 10 line

- [ ] **Step 3: Commit** — `git commit -am "Block 2: later block briefs follow the story (policy, cuts, demo, name)"`

### Task 4: `docs/dev/teacher-message.md`

**Files:**
- Create: `docs/dev/teacher-message.md`

- [ ] **Step 1: Write** a one-line note at the top ("draft: rewrite in your own words; you send it"), then
  `## English` and `## Türkçe`, each ≤ 150 words, same content: the project was registered as "automated log
  analysis + an AI assistant" and still is; the log analysis now also identifies whether an intruder is a human, a
  script or an AI agent (a "reverse Turing test") and picks a safe response for each; the assistant explains
  every decision; the ML study for the course items now uses our own lab session data (NSL-KDD kept as a
  baseline); presentation Thu 17 December; ask whether this change is acceptable.

- [ ] **Step 2: Verify**

Run: `grep -nE '^## (English|Türkçe)' docs/dev/teacher-message.md` → 2 lines
Read both against story.md "Cuts": nothing cut (laptop live run, Docker, decoy shell, CrowdSec) is promised.

- [ ] **Step 3: Commit** — `git add docs/dev/teacher-message.md && git commit -m "Block 2: scope-change message draft for the teacher, EN + TR (I12)"`

### Task 5: Close the block

**Files:**
- Modify: `docs/dev/self-review-2026-12-02.md`, `docs/dev/superpowers/plans/2026-12-02-remake-master-plan.md`,
  `docs/lab-notebook.md`

- [ ] **Step 1:** Self-review markers: D4 `DECIDED <commit> (timeline in story.md; prose = student)`; I8 `DECIDED
  <commit>, text removal MOVED to block 10`; I9, I10, I11, I13, I14 `FIXED <commit> (Block 2)`; I12 `FIXED
  <commit> (message drafted; student sends)`; I22 `DECIDED <commit> (Skynet), renames MOVED to blocks 7, 10`.
- [ ] **Step 2:** Master plan status table: Block 2 → `☑ [plan](2026-12-02-block-2-story.md)`.
- [ ] **Step 3:** Notebook "Block 2 result (2026-12-02)": the decisions in 5 bullets, links to story.md and
  teacher-message.md.
- [ ] **Step 4: Done-when**
  - `docs/story.md` exists and **the user approved it** (ask, wait).
  - teacher message drafted (Task 4).
  - every later brief matches the story (Task 3 Step 2 greps).
  - `cd victim && python -m unittest discover -s tests` → OK (no code changed; sanity).
- [ ] **Step 5: Commit** — `git commit -am "Block 2 closed: question, name, demo, cuts (D4, I8-I14, I22)"`

## Out of scope (owner)

Report prose and slide text (student); literature and citation checks (Block 9); renaming strings in code and the
dashboard title (Block 7); removing the 57 % claim from docs, README (Block 10); the `owner_jobs` label (Block 3).

## Self-review

- Every finding ID (D4, I8–I14, I22) has a task and a grep check; I8 and I22 are decided here and their text
  changes move to the owning blocks, each with a grep in that block's done-when.
- No step says "update" without the exact change.
- No live evidence is needed (documents only).
- Proportion: five doc tasks, no code, about an hour.
