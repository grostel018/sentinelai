# Block 10 — Docs refresh and report/slides support — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. **No code/doc edits before the student approves this plan** (master-plan Block protocol step 5).

**Goal:** Every repo doc tells the same current story (3-class reverse Turing test, name *Skynet*, out-of-sample numbers), and the student has every table, figure, number and outline — each with a generating command — to write the report and build the slides.

**Architecture:** This is a docs/academic block: no victim or model behaviour changes except one labelling line in `victim/ai_impact.py`. The work is (1) create the missing repo-root files (README, LICENSE, THIRD_PARTY); (2) reorganise `docs/` into an index + a `docs/dev/` area for Claude's working files; (3) rebuild the four stale, pre-remake docs (`defense-prep.md`, `presentation.md`, `report.md`, `project-guide.md`) onto the new results; (4) build a numbers pack and verify the figure set; (5) write ADR-004; (6) a consistency sweep that proves no doc still carries an old class, a dropped claim or a stale headline; (7) define and verify the submission package. "Tests" here are greps, regenerate commands, link checks and a fresh-clone run, not unit tests.

**Tech Stack:** Markdown; Python 3.14 stdlib (victim) / sklearn desktop only for regeneration; `git archive`; `grep`. No new dependencies.

**Spec:** `docs/dev/superpowers/plans/2026-12-02-remake-master-plan.md` (Block 10 brief, around line 440; repo-readiness findings R1, R3–R7 around line 464) + `docs/dev/self-review-2026-12-02.md` (findings I16, D4, I19, I8, I22). Research: `docs/lab-notebook.md` "Block 10 research (2026-12-09)". Canonical claims/numbers source: `docs/story.md` (Claim list + Section map), `docs/operator-results.md`, `docs/benchmark.md`, `docs/dataset.md`.

## Global Constraints

- **The student writes all report prose** (Turnitin AI-detection ≤ 40 %). This block produces skeletons, tables, figures, outlines, numbers and pointers — **never submission-ready prose**. `report.md` is a section skeleton with data pointers only.
- **Name is `Skynet`** in README, slides, dashboard title and report; folder `automated_flag` and GitHub repo `sentinelai` keep their names and the README says so in one line (I22, `docs/story.md` "Name").
- **Every number** that appears in `docs/defense-prep.md` and the `docs/presentation.md` slides outline must have a row in `docs/numbers-pack.md` (claim → source file → command). No hand-typed number without a source (I8/I19).
- **No doc may mention a dropped claim or an old class.** Old classes = `owner`, the 4-class set, `testuser`-as-class. Dropped claims = the "57 % → 100 % of attacks blocked" headline anywhere except `docs/ai-impact.md` (where it stays, explicitly labelled synthetic).
- **Victim code stays stdlib-only**; the one `ai_impact.py` edit is desktop-side text and changes no logic.
- **Full test suite stays green at every commit:** `cd victim && python -m unittest discover -s tests` → OK (skipped=27, xfail=1) on the desktop.
- Never commit secrets (`.env`, keys, `agentlab.pw`, `*.db` except the whitelisted demo/benchmark DBs).
- Commit trailer: `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`.

## Decisions for the student (R5 — the student decides, this block does not)

Surface these before/at approval; the block proceeds with the stated default unless the student changes it. These are the only open decisions.

| # | Decision | Default taken by this plan | Why it is the student's |
|---|---|---|---|
| R5a | Keep the GitHub repo **private until grades are out**? | **Private** — do not push to a public remote; README/submission assume private. | Turnitin scans the web; a public `docs/report.md` draft could raise the student's own similarity score. |
| R5b | The typed sessions under `victim/logs/sessions/` (Block 4 recorded **one typist, the student — no friend was available**, see Block 4 plan) — any other person's data to drop before a public copy? | **Keep** (they are the student's own). If any is someone else's, the student names it and it is dropped from a public copy only. | It is personal data; only the student knows whose. |
| R5c | Personal names in the repo (GitHub handle in `CLAUDE.md`, VM name `Rostelserver`). | **Keep** — fine for the teacher. | A privacy choice, only for a public copy. |
| R5d | `THIRD_PARTY.md` attribution for `victim/logs/external/` (Task 3 writes it). | **Write it** — the sets are redistributable (CC BY 4.0 / CC0 / Zenodo). | Student confirms author credit lines are acceptable. |
| R5e | Root `LICENSE` = **MIT**? | **MIT** (name = the student). | The student owns the copyright and the licence choice. |
| R5f | For the emailed archive, `export-ignore` `docs/dev/**` (Claude working files) so only student-facing docs ship? | **Do not export-ignore** — ship everything tracked (the teacher may want the ADRs and notebook). | The student decides what the grader sees. |

**Plus the Done-when sign-off (D4/I19):** the student confirms the numbers pack + figures + outlines are enough to write the report and slides from. This block cannot self-certify that.

## Review Focus (most likely to bite)

1. **A moved doc leaves dead links.** Moving `docs/dev/superpowers/`, `self-review`, `week*-report`, `teacher-message` under `docs/dev/` breaks every relative link and the master plan's kickoff template. → Task 3 greps the whole tree for the old paths and fixes each; the consistency sweep (Task 13) re-greps for broken `](` links.
2. **Regenerating `ai-impact.md` re-introduces a bare `57 % → 100 %` or drops the synthetic label.** → Task 6 edits the generator, regenerates, and asserts the synthetic label is in the first lines AND that `defense-prep.md`/`presentation.md` have no such headline.
3. **A number in `defense-prep.md`/slides has no `numbers-pack.md` row** (the exact I8 failure). → Task 5/13 extract every number token from both docs and fail if any lacks a source row.
4. **A rewritten doc still carries an old class or the SentinelAI-only framing.** → Task 13 greps all `docs/**` + README for `owner`-as-class, `SentinelAI` (as the product name), `advis`/"never blocks on its own", 4-class language.
5. **The submission archive leaks a secret or a local DB, or the quick start fails from a clean copy.** → Task 14 unzips `git archive` of the tag into an empty temp dir, greps it for `.env`/`*.db` (minus whitelisted), and runs the README quick start + test suite there.

---

## Finding → task → proving check (master-plan requirement: every finding ID gets a task and a check that fails without the fix)

| Finding | Task | Proving check |
|---|---|---|
| I16 (stale, contradicting docs) | 6,7,8,9,10,12,13 | Task 13 sweep: `grep` finds no old class / dropped claim / stale headline / `SentinelAI`-as-product across `docs/**` + README; the four rebuilt docs cite only `story.md`/`operator-results.md`/`benchmark.md`/`dataset.md` numbers. |
| D4 (report is the grade risk) | 5,9,11,12 | `report.md` is a section skeleton with pointers and **no prose paragraphs**; numbers pack + figures exist; student signs off (Decisions "Plus"). |
| I19 (proportion: material not prose) | 5,9 | Numbers pack + skeleton carry data/commands; no generated prose to copy (grep: `report.md` body is headings + pointer lists only). |
| I8 (57 %→100 % only if labelled synthetic) | 6,7,8 | `grep -nE '57 ?%|100 ?%' docs/defense-prep.md docs/presentation.md` → empty; `docs/ai-impact.md` first 3 lines contain `synthetic data`. |
| I22 (three names) | 1,8 | README + `presentation.md` use `Skynet` and state the repo is `sentinelai`; `grep -n 'SentinelAI' README.md docs/presentation.md` → only as an explicit alias note, if at all. |
| old Task 14 (ADR-004, freeze docs) | 11 | `docs/adr/ADR-004-operator-classification.md` committed and linked from `docs/README.md` + ADR index. |
| R1 (no README/LICENSE) | 1 | `README.md` and `LICENSE` exist at repo root; clean-clone quick start works (Task 14). |
| R3 (docs scattered) | 3 | `docs/README.md` index exists; working files live under `docs/dev/`; no dead links (Task 13). |
| R4 (.gitignore gaps) | 4 | `.gitignore` contains `.pytest_cache/` (already present) and the demo/benchmark DB exceptions; README says how to rebuild the optional `*.joblib`. |
| R5 (public-push decisions) | Decisions table | Each R5 item recorded with the student's answer before close. |
| R6 (stale demo scripts) | — | Already FIXED c8ce44d; Task 13 re-greps that no doc points at deleted `deploy/demo.py` / `sentinel-demo.db`. |
| R7 (submission package) | 14 | `git archive <tag>` unzips clean (no secrets/local DB), quick start + tests pass in the unzip. |

---

## File structure

**Create:** `README.md`, `LICENSE`, `THIRD_PARTY.md` (repo root); `docs/README.md` (index); `docs/numbers-pack.md`; `docs/adr/ADR-004-operator-classification.md`; `docs/dev/` (moved working files).
**Modify (rebuild):** `docs/defense-prep.md`, `docs/presentation.md`, `docs/report.md`, `docs/project-guide.md`; `victim/ai_impact.py` (label line) → regenerates `docs/ai-impact.md`; `docs/course-requirements.md` (status refresh); `.gitignore` (only if a gap remains); `docs/dev/self-review-2026-12-02.md` + master-plan status table (close step).
**Verify only:** `docs/figures/*`, `docs/operator-results.md`, `docs/benchmark.md`, `docs/story.md`, `docs/dataset.md`.

---

## Task 1 — README.md + LICENSE at the repo root (R1, I22)

**Files:** Create `README.md`, `LICENSE` (root).

- [ ] **Step 1 — Write `LICENSE`:** MIT, year 2026, copyright holder = the student's name (ask at approval; default the GitHub owner name). Verbatim MIT text.
- [ ] **Step 2 — Write `README.md`** with these sections (R1 spec), name **Skynet**, every runnable line copied from existing working commands:
  - One paragraph: what Skynet is (live SSH reverse Turing test: human / script / ai_agent, blocks automation, never a human), one line that the repo is `sentinelai` and the folder `automated_flag`.
  - A screenshot: embed `docs/figures/block7_replay.png`.
  - **Quick start** (stdlib only, any OS): `python victim/dashboard.py --demo` → `http://127.0.0.1:8787/`.
  - **Run the tests:** `cd victim && python -m unittest discover -s tests` (note: sklearn tests skip without the desktop requirements; expected `OK skipped=27 xfail=1`).
  - **Reproduce the results:** `pip install -r requirements.txt` then `python victim/operator_train.py`; (optional live ML scorer) `python victim/ml_train.py` rebuilds `victim/model/sentinel_iforest.joblib` (R4: it is gitignored and optional — the pipeline runs without it).
  - **Full lab (optional):** VMs, `bash deploy/lab-check.sh`, `bash deploy/deploy-victim.sh`.
  - Layout (top-level dirs), data sources (one line each incl. a pointer to `THIRD_PARTY.md`), limits (one-line pointer to `docs/dataset.md#limits` and `docs/operator-results.md` §9).
  - A line: lab passwords (`letmein`, bait) are deliberate decoys on a host-only network (R5e context).
- [ ] **Step 3 — Check:** `test -f LICENSE && test -f README.md`; `grep -q Skynet README.md`; `grep -q sentinelai README.md`; `grep -Eq '57 ?%|100 ?%' README.md` must be **false** (no blocked-attacks headline in README).
- [ ] **Step 4 — Commit:** `docs: add root README (Skynet quick start) and MIT LICENSE (R1, I22)`.

## Task 2 — THIRD_PARTY.md (R5d)

**Files:** Create `THIRD_PARTY.md` (root).

- [ ] **Step 1 — Read each dataset's own licence** under `victim/logs/external/` (`cowrie_zenodo21260400`, `durand_ctf`, `svabensky`): open any `LICENSE`/`README` shipped in each dir; copy the Zenodo Cowrie set's licence text verbatim (do not trust memory — lab-notebook Block 10 research note).
- [ ] **Step 2 — Write `THIRD_PARTY.md`:** one block per dataset with creator/author, source URL + id (Zenodo 21260400; Durand github.com/mathis-durand/honeypot-based-ctf-dataset CC0; Švábenský Zenodo 6670113 CC BY 4.0), the licence name + link, **"Modified: yes — converted to `Session` fixtures by `victim/<converter>.py`"**, and (CC BY) the warranty-disclaimer line. Link it from README "data sources".
- [ ] **Step 3 — Check:** `grep -q 'CC BY 4.0' THIRD_PARTY.md && grep -q CC0 THIRD_PARTY.md && grep -qi modified THIRD_PARTY.md`.
- [ ] **Step 4 — Commit:** `docs: add THIRD_PARTY attribution for external datasets (R5d)`.

## Task 3 — Reorganise docs into an index + docs/dev/ (R3)

**Files:** Create `docs/README.md`; `git mv` working files into `docs/dev/`.

- [ ] **Step 1 — Move working files** with `git mv` (preserves history): `docs/dev/self-review-2026-12-02.md`, `docs/dev/week1-report.md`, `docs/dev/week3-brief.md`, `docs/dev/teacher-message.md`, `docs/dev/agents/` (if present), and `docs/dev/superpowers/` → under `docs/dev/` (i.e. `docs/dev/superpowers/...`, `docs/dev/self-review-2026-12-02.md`, …). `CLAUDE.md` and `.claude/launch.json` **stay** (harmless; R3 leaves this to the student — default keep).
- [ ] **Step 2 — Fix every reference to a moved path.** `grep -rn 'docs/dev/superpowers\|docs/self-review\|docs/dev/week1-report\|docs/dev/week3-brief\|docs/dev/teacher-message\|docs/dev/agents' --include=*.md --include=*.py .` and rewrite each hit to its `docs/dev/...` path. Includes the master plan's kickoff template and the Finding→block tables, and this plan's own Spec path once moved. (Note: this plan file moves with `docs/dev/superpowers/` — update links accordingly.)
- [ ] **Step 3 — Write `docs/README.md`** = the "start here" index: Story (`story.md`), Dataset (`dataset.md`), Results (`operator-results.md`, `benchmark.md`, `ai-impact.md`), Code tour (`code-tour.md`), Numbers pack (`numbers-pack.md`), ADRs (`adr/`), Lab notebook (`lab-notebook.md`), and a "Dev / process files" line pointing at `docs/dev/`.
- [ ] **Step 4 — Check:** `test -f docs/README.md`; `test -d docs/dev/superpowers`; link check — resolve every `](...)` target in `docs/*.md` + README against the tree, finds no missing target (also in Task 13).
- [ ] **Step 5 — Run the suite** (`cd victim && python -m unittest discover -s tests`) to confirm no moved path broke a test fixture reference. Expected `OK skipped=27 xfail=1`.
- [ ] **Step 6 — Commit:** `docs: add docs/README index and move process files under docs/dev (R3)`.

## Task 4 — .gitignore verify + optional-joblib note (R4)

**Files:** Modify `.gitignore` only if a gap remains; the README note is in Task 1.

- [ ] **Step 1 — Verify** `.gitignore` already contains `.pytest_cache/` (line 24), `!victim/demo/skynet-demo.db`, `!victim/logs/benchmark/**/sentinel.db`, `victim/model/*.joblib`. If all present (they are as of this plan), make **no** edit.
- [ ] **Step 2 — Confirm** the README (Task 1) states the optional joblib rebuild command. No separate commit if `.gitignore` is unchanged; otherwise `chore: close .gitignore gap (R4)`.

## Task 5 — Numbers pack (I8 guard, I19; done-when "every number has a source line")

**Files:** Create `docs/numbers-pack.md`.

- [ ] **Step 1 — Write `docs/numbers-pack.md`:** a table `claim | value | source file (+section) | generating command`, one row per headline number, values copied verbatim from the sources:
  - operator macro F1 `0.952 [0.913–0.982]` (gaussian_nb, deployed), accuracy `0.933`, ROC-AUC `0.968`, per-class F1 human `1.000` / script `0.936` / ai_agent `0.921`; RF ties within CI `[-0.018, 0.073]` — `docs/operator-results.md` §1 — `python victim/operator_train.py`.
  - held-out framework scores — `operator-results.md` §4 — same command.
  - external sets: durand called human `626/839`, svabensky `345/352` — §6 — same command.
  - live policy (two-key): lab typed human `0/9 [0.0–33.6 %]`, pasted `1/9`, reconnect `95/97` merged vs `28/97` per-connection — §10 — same command.
  - dataset: 165 sessions, 2 AI frameworks × 3 models, human 9 typed on 3 days — `docs/dataset.md` — `python victim/dataset_stats.py --external victim/logs/external --strict`.
  - benchmark: fail2ban vs Skynet, innocent 4/4 review, block effect before 3/3 resumed / after 3/3 closed — `docs/benchmark.md` — `python victim/benchmark.py --inputs victim/logs/benchmark/2026-12-09 --out docs/benchmark`.
  - the two DROPPED claims row (57 %→100 % synthetic; "RF is best") with status DROPPED and where they may / may not appear.
- [ ] **Step 2 — Check:** every row has a non-empty command column (a column-count-aware check in execution; no row ends at the source column).
- [ ] **Step 3 — Commit:** `docs: add numbers pack (claim -> file -> command) (I8, I19)`.

## Task 6 — ai_impact.py synthetic label + regenerate ai-impact.md (I8)

**Files:** Modify `victim/ai_impact.py` (header-writing code); regenerate `docs/ai-impact.md`.

- [ ] **Step 1 — Find** the code in `victim/ai_impact.py` that writes the `# SentinelAI — What the AI changes` title + the first italic line; change the title to `# Skynet — synthetic AI-impact study` and make the first body line begin `**Synthetic data** (generated by \`victim/synth.py\`, whose generators match the rules — this study is kept only as a labelled-synthetic baseline, not a headline):`.
- [ ] **Step 2 — Regenerate:** `python victim/ai_impact.py`.
- [ ] **Step 3 — Check:** `head -3 docs/ai-impact.md | grep -qi 'synthetic data'` passes; the 57 %→100 % table may remain **in this file only**.
- [ ] **Step 4 — Run the suite** (ai_impact may have a test) — expected green.
- [ ] **Step 5 — Commit:** `docs: label ai-impact.md as synthetic in its generator (I8)`.

## Task 7 — Rebuild defense-prep.md on the new results (I16, I8)

**Files:** Rewrite `docs/defense-prep.md`.

- [ ] **Step 1 — Rewrite** as speaking notes for the 3-class reverse Turing test: checklist (test suite `OK skipped=27 xfail=1`; `python victim/dashboard.py --demo`; demo video/laptop status), the real demo (`bash deploy/demo-shots.sh` live / `python victim/dashboard.py --demo` replay), headline numbers **from the numbers pack only** (macro F1 0.952, human 0/9 blocked, reconnect 95/97, fail2ban vs Skynet, block ends session), Q&A updated to the new design (why 3 classes; two-key rule; label-by-account no leak; honest limits from `operator-results.md` §9). First line: "Every number here has a row in `docs/numbers-pack.md`."
- [ ] **Step 2 — Check (done-when):** `grep -nE '57 ?%|100 ?%' docs/defense-prep.md` → **empty**; `grep -n 'NSL-KDD.*80' docs/defense-prep.md` → empty (old headline gone); `grep -niE '\bowner\b class|advis' docs/defense-prep.md` → empty.
- [ ] **Step 3 — Commit:** `docs: rebuild defense-prep on 3-class operator results (I16, I8)`.

## Task 8 — Rebuild presentation.md outline (I16, I22, I8)

**Files:** Rewrite `docs/presentation.md`.

- [ ] **Step 1 — Rewrite** as a slide **outline** (not prose): title *Skynet*; problem (AI agents run intrusions, fail2ban sees only failed logins); idea (reverse Turing test, 3 classes, labels by account); method (features incl. typing/timing + bait, DT/NB/KNN/RF, leave-one-group-out); results slide (macro F1 0.952 + figures `operator_models.png`/`operator_confusion.png`, held-out, policy safety 0/9, fail2ban table, block-ends-session); demo slide; limits (`operator-results.md` §9); each number tagged with its numbers-pack source. State the repo is `sentinelai` on the title or closing slide.
- [ ] **Step 2 — Check (done-when):** `grep -nE '57 ?%|100 ?%' docs/presentation.md` → **empty**; `grep -q Skynet docs/presentation.md`; `grep -niE 'advis|never (fires|blocks)' docs/presentation.md` → empty (old "AI only advises" framing gone).
- [ ] **Step 3 — Commit:** `docs: rebuild presentation outline for Skynet 3-class study (I16, I22)`.

## Task 9 — Reduce report.md to a section skeleton with pointers (D4, I19)

**Files:** Rewrite `docs/report.md`.

- [ ] **Step 1 — Replace** the body with the course report structure (items 9–16 from `course-requirements.md`, matching `story.md` section map). Under each heading: a bullet list of **what goes here** and **source pointers** (file + section + figure + numbers-pack rows) — **no written paragraphs the student would copy.** A top banner: "Skeleton only — the student writes all prose (Turnitin ≤ 40 %). Data: `docs/numbers-pack.md`."
- [ ] **Step 2 — Check:** no prose paragraph (a heuristic grep for long sentence lines outside the banner/pointers finds none); every section has a `docs/...` pointer.
- [ ] **Step 3 — Commit:** `docs: reduce report.md to a section skeleton with data pointers (D4, I19)`.

## Task 10 — Refresh project-guide.md + weekly entry (I16, weekly rule)

**Files:** Rewrite the body of `docs/project-guide.md`; add the progress-log entry.

- [ ] **Step 1 — Rewrite** the guide to the current system (name Skynet; 3 classes labelled by account; detect→decide→explain with the two-key policy; per-IP windows; auth.log authenticity; dashboard + assistant; demo paths). Replace the stale file table, test counts and 4-class/advisory language; point ML-study details at `operator-results.md` and `ml_study/`.
- [ ] **Step 2 — Add a progress-log row** dated `2026-12-16` (week-milestone, plain language): Block 10 done — docs unified under the Skynet story, README/LICENSE/THIRD_PARTY added, numbers pack + figures ready for the report/slides, submission archive defined. (This satisfies the weekly project-guide rule for the 12-11→12-16 milestone.)
- [ ] **Step 3 — Check:** `grep -niE '\bowner\b class|advis|138 tests|194 tests|SentinelAI' docs/project-guide.md` → empty (old framing/name gone); `grep -q Skynet docs/project-guide.md`.
- [ ] **Step 4 — Commit:** `docs: refresh project-guide to the Skynet 3-class story + weekly entry (I16)`.

## Task 11 — ADR-004 operator classification (old Task 14)

**Files:** Create `docs/adr/ADR-004-operator-classification.md`.

- [ ] **Step 1 — Write ADR-004** (one page, same style as ADR-001..003): context (4→3 classes, labels by account, A1 owner-blocked defect); decision (classes `human`/`script`/`ai_agent`; label from login account; deployed `gaussian_nb`, threshold 0.500, two-key block rule, human-in-set → review); consequences (no label leak check; small sample limit; pasted-command edge). Link from `docs/README.md` and the ADR list.
- [ ] **Step 2 — Check:** `test -f docs/adr/ADR-004-operator-classification.md`; linked from `docs/README.md`.
- [ ] **Step 3 — Commit:** `docs: add ADR-004 operator classification (Task 14)`.

## Task 12 — Verify/complete the figure set (Results tab + slides)

**Files:** `docs/figures/*` (verify; regenerate if stale).

- [ ] **Step 1 — Confirm** the figures the slides/Results cite exist and are current: `operator_models.png`, `operator_confusion.png`, `operator_importance.png`, `dataset_gaps.png`, `block7_replay.png`. If any is older than `docs/operator-results.json`, regenerate via `python victim/operator_train.py` (it writes the figures) and `python victim/dataset_stats.py ...`.
- [ ] **Step 2 — Check:** each figure referenced in `presentation.md`/`operator-results.md`/README resolves to a file on disk.
- [ ] **Step 3 — Commit** (only if a figure changed): `docs: regenerate operator figures for the slide set`.

## Task 13 — Consistency sweep (I16; Review Focus 1,3,4)

**Files:** none new — a verification task that may send fixes back to Tasks 6–12.

- [ ] **Step 1 — Old-class / stale sweep:** `grep -rniE '\bowner\b|SentinelAI|four class|4 class|advis|never (fires|blocks) on its own' docs/*.md docs/dev/*.md README.md THIRD_PARTY.md` — every hit is either corrected, or an explicit historical note (e.g. self-review under `docs/dev/` describing the fixed defect) that is allowed. Record the allow-list in the commit message.
- [ ] **Step 2 — Dropped-claim sweep:** `grep -rnE '57 ?%|100 ?% of attacks' docs/*.md README.md` returns hits **only** in `docs/ai-impact.md`.
- [ ] **Step 3 — Numbers-have-a-source sweep:** extract number tokens from `defense-prep.md` and `presentation.md` and confirm each appears in `docs/numbers-pack.md` (per number).
- [ ] **Step 4 — Dead-link + stale-script sweep:** resolve every `](...)` in `docs/*.md` + README against the tree; `grep -rn 'deploy/demo.py\|sentinel-demo.db\|owner_jobs' docs/*.md README.md` → empty (R6 stays fixed).
- [ ] **Step 5 — Run the full suite** green.
- [ ] **Step 6 — Commit** any fixes: `docs: consistency sweep — no stale claims, classes or dead links (I16)`.

## Task 14 — Submission package = git archive of the tagged commit (R7)

**Files:** none committed except possibly `.gitattributes` (if R5f chosen) and a README "Submission" line.

- [ ] **Step 1 — (If R5f = yes)** add `docs/dev/** export-ignore` to `.gitattributes` and commit. Default: skip.
- [ ] **Step 2 — Tag** the close commit (after Task 15's close commit) `submission-2026-12-16` (or the student's chosen tag).
- [ ] **Step 3 — Archive:** `git archive --format=zip --prefix=skynet-submission/ -o "$TMP/skynet-submission.zip" <tag>`.
- [ ] **Step 4 — Clean-room check (done-when "a stranger can follow the README from a fresh clone"):** unzip into an **empty temp dir** (not the worktree); assert no secret/local DB leaked: `grep -rl 'sk-or-\|BEGIN .*PRIVATE KEY' <dir>` empty, and no `.db` except `victim/demo/skynet-demo.db` + `victim/logs/benchmark/**/sentinel.db`; then run the README quick start (`python victim/dashboard.py --demo`, curl `127.0.0.1:8787`) and `cd victim && python -m unittest discover -s tests` → `OK skipped=27 xfail=1`.
- [ ] **Step 5 — Record** the archive path + the clean-room result in the lab notebook; add a one-line "Submission package" section to the README pointing at the `git archive` command.
- [ ] **Step 6 — Commit** the README/notebook note: `docs: define and verify git-archive submission package (R7)`.

## Task 15 — Close the block

**Files:** `docs/dev/self-review-2026-12-02.md` (moved), `docs/dev/superpowers/plans/2026-12-02-remake-master-plan.md` (moved), `docs/lab-notebook.md`, `docs/project-guide.md` (done in Task 10).

- [ ] **Step 1 — Mark findings** in the (moved) self-review: I16, D4, I19, I8 (text-removal part), I22 (README/slides part), R1, R3, R4, R5, R7 → `FIXED <commit>` with the relevant commit.
- [ ] **Step 2 — Tick Block 10** ☑ in the master-plan status table with a `[plan](...)` link to this file (at its moved path).
- [ ] **Step 3 — Add a Block 10 result note** to `docs/lab-notebook.md` (what landed, the clean-room result, the student's R5 answers).
- [ ] **Step 4 — Run the full suite** green; **Step 5 — Commit:** `docs: close Block 10 (I16, D4, I19, I8, I22, R1, R3-R5, R7)`.

---

## Out of scope (and who owns it)

- **Report prose and slide text** — the student (Global Constraint).
- **Any model/policy/feature change** — Blocks 5, 6 (done). This block changes only one label line in `ai_impact.py`.
- **Pushing to a public remote / making the repo public** — the student's call (R5a); this block keeps it private.
- **Literature prose and new sources** — Block 9 (done); Block 10 only links `literature-sources.md`.
- **Demo video recording and the laptop `--demo` check** — the student (Block 8 left these to them); Block 10 only states their status in `defense-prep.md`/`project-guide.md`.

## Done-when (final verification — run all before close)

1. `grep -nE '57 ?%|100 ?%' docs/defense-prep.md docs/presentation.md` → empty.
2. `head -3 docs/ai-impact.md | grep -qi 'synthetic data'` → passes.
3. README and `presentation.md` use `Skynet` and state the repo is `sentinelai`.
4. No doc mentions a dropped claim or an old class (Task 13 sweeps pass; historical notes under `docs/dev/` allow-listed).
5. Every number in `defense-prep.md` and the slides outline has a `docs/numbers-pack.md` row.
6. `docs/adr/ADR-004-operator-classification.md` committed and linked.
7. From a **fresh clone / clean unzip** (not the worktree): `python victim/dashboard.py --demo` serves the demo AND `cd victim && python -m unittest discover -s tests` → `OK skipped=27 xfail=1`.
8. The student confirms the numbers pack + figures + outlines are enough to write the report and slides from (R5 "Plus").

## Self-review (writing-plans)

1. **Spec coverage:** Every Block 10 finding ID (I16, D4, I19, I8, I22, Task-14/ADR-004, R1, R3–R7) maps to a task and a proving check in the Finding table. ✓
2. **Step scan:** Steps are single actions with a checkable result (write → grep/regenerate → commit). No "TBD"/"handle edge cases"; the only code bodies are the exact label string (Task 6) and grep/archive commands. ✓
3. **Type/name consistency:** File paths and the name `Skynet`, repo `sentinelai`, deployed `gaussian_nb`/threshold `0.500`, macro F1 `0.952` are used identically across tasks and copied from the sources. ✓
4. **Review Focus:** The five most-likely failures (dead links from the move, regenerated bare headline, number without a source, old class/old name surviving, archive leak/clean-run) each have an owning task + check. ✓
5. **Proportion:** Plan ≈ the size of the briefs it implements; no generated prose (that would be the student's job anyway). ✓
- Anti-shortcut: no finding is "fixed by documenting" except where the master plan allows (limits sentences live in `operator-results.md` §9, cited not rewritten); every rewrite task has a grep that fails if the stale content survived; live/clean-room evidence is required by Task 14.
