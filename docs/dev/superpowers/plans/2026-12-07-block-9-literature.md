# Block 9 — Literature Rebuild and Citation Check Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** rebuild `docs/literature-sources.md` around the research question in `docs/story.md` (30 review papers, every source checked at its source page and flagged) and add a test that fails when any doc cites a paper that is not on the checked list.

**Architecture:** one machine-readable source list (`docs/literature-sources.md`: each entry has `key`, `theme`, `verified` lines) plus one stdlib test (`victim/tests/test_citations.py`) that parses it, counts it, and scans every repo doc for citation keys (arXiv ids, DOIs, Zenodo records, academic URLs). Verification is done by reading source pages (arXiv abstract pages, publisher/DBLP pages); each check is logged in the lab notebook. Notes only: the student writes the review prose.

**Tech Stack:** Markdown; Python 3.12 stdlib `unittest` + `re` + `pathlib` (desktop); web fetch for verification.

**Spec:** `docs/dev/superpowers/plans/2026-12-02-remake-master-plan.md` (Block 9 brief, Block protocol), `docs/dev/self-review-2026-12-02.md` (I17, I18), `docs/story.md` (research question, section map), lab notebook "Block 9 research (2026-12-07)".

## Global Constraints

- **The student writes all report prose** (Turnitin AI-detection ≤ 40 %). `literature-sources.md` holds bullet notes (what the paper did, what it found, the link to Skynet), never paragraphs ready to paste.
- 20–30 review papers in total (course item 2); ≥ 8 on the new themes; every source with a verified flag (master plan Block 9 "Done when").
- Tests are `unittest`, run as `python -m unittest discover -s tests` from `victim/`; full suite green at every commit. Starting state: `Ran 440 tests ... OK (skipped=22)` at b5bdc23.
- `victim/` code ships to the victim (stdlib only, Python 3.14); `docs/` does not ship, so the new repo tests must skip (not fail) when `docs/` is absent.
- Copyright: no quote longer than 15 words from any paper in the notes.
- Never commit secrets.

## Decisions (settled with the student, 2026-12-07)

1. **Baseline sources kept (8, "Core 6 + NSL-KDD numbers"):** Denning 1987, Sommer & Paxson 2010, Arp et al. 2022, Alahmadi et al. 2022, Tavallaee et al. 2009, Breiman 2001, Yin et al. 2017, Andalib & Vakili 2020. The other 18 old entries move to "Checked, not cited" with their old flags.
2. **Methods papers** (conformal, leakage, calibration, SPRT, …) go to a separate "Methods references (not counted)" section with a verified flag each; they do not count toward 20–30.
3. **New-theme review papers (22)** — all read at the source on 2026-12-07 (notebook "Block 9 research"):

| ID | Theme tag | Paper | Key |
|---|---|---|---|
| N1 | `llm-agent-detection` | Reworr & Volkov 2024, LLM Agent Honeypot | `arxiv:2410.13919` |
| N2 | `llm-agent-detection` | Pasquini, Reworr et al. 2026, Say Shibboleth | `arxiv:2611.12386` |
| N3 | `llm-agent-detection` | Ediga & Chattopadhyay 2026, Trace (WAITI @ ACSAC) | `arxiv:2605.01186` |
| N4 | `llm-agent-detection` | Choudhary et al. 2026, What Does It Take to Detect an AI Agent? | `arxiv:2607.26935` |
| N5 | `llm-agent-detection` | Wang, Shafiq, Vekaria 2026, FP-Agent | `arxiv:2605.01247` |
| N6 | `llm-agent-detection` | Fayolle et al. 2026, Nobody Knows You're an LLM Bot | `arxiv:2606.30119` |
| N7 | `llm-agent-detection` | Nilforushan et al. 2026, Are Web Agents Still Detectable? | `arxiv:2611.31962` |
| N8 | `ai-honeypots` | Sladić et al. 2024, LLM in the Shell (EuroS&PW) | `arxiv:2309.00155`, `doi:10.1109/eurospw61312.2024.00054` |
| N9 | `ai-honeypots` | Sladić et al. 2025, VelLMes (ADD @ EuroS&P) | `arxiv:2510.06975`, `doi:10.1109/eurospw67616.2025.00082` |
| N10 | `ai-honeypots` | Bridges et al. 2025, SoK: Honeypots & LLMs | `arxiv:2510.25939` |
| N11 | `bot-vs-human` | Alt 2026, RIT MS thesis, attacker automation level | `url:repository.rit.edu/theses/12605` |
| N12 | `bot-vs-human` | Shamsi et al. 2022, Measuring and Clustering Network Attackers (WTMC) | `arxiv:2206.13614` |
| N13 | `bot-vs-human` | DeAlcala et al. 2023, BeCAPTCHA-Type (CVPRW) | `arxiv:2207.13394` |
| N14 | `bot-vs-human` | Condrey 2026, timing-forgery attacks on keystroke detection | `arxiv:2601.17280` |
| N15 | `reverse-turing` | von Ahn, Blum, Hopper, Langford 2003, CAPTCHA (EUROCRYPT, LNCS 2656, 294–311) | `doi:10.1007/3-540-39200-9_18` |
| N16 | `reverse-turing` | Turing 1950, Computing Machinery and Intelligence (Mind) | DOI read at the source in Task 2 |
| N17 | `reverse-turing` | Zhu et al. 2026, Turing Test on Screen | `arxiv:2604.09574` |
| N18 | `defensive-injection` | Pasquini, Kornaropoulos, Ateniese 2024, Mantis | `arxiv:2410.20911` |
| N19 | `defensive-injection` | Heckel & Weller 2024, Countering Autonomous Cyber Threats (MPhil thesis) | `arxiv:2410.18312` |
| N20 | `defensive-injection` | Rassul & Rashid 2026, AgentShield | `arxiv:2605.11026` |
| N21 | `defensive-injection` | Greshake et al. 2023, Indirect Prompt Injection | `arxiv:2302.12173` |
| N22 | `llm-agent-detection` | Happe, Kaplan, Cito, LLMs as Hackers (hackingBuddyGPT; the agent we run) | `arxiv:2310.11409`, `doi:10.1007/s10664-025-10758-3` |

Replacement pool if one of N1–N22 fails a body check in Task 2 (take in this order): Kang et al. `arxiv:2606.20910`; Xie et al. `arxiv:2609.08093`; Cermáková & Kütük (AAU thesis URL); Fang et al. `arxiv:2402.06664`; Deng et al. `arxiv:2308.06782`. Unused pool papers go to "Checked, not cited".

## Review Focus

1. A citation added to a doc after this block (e.g. Block 10 writing `docs/defense-prep.md`) without a list entry: `test_every_doc_citation_is_listed` scans all of `docs/**/*.md`, so it fails then; Task 1's `test_unlisted_key_is_reported` pins the mechanism.
2. The same paper written two ways (`arXiv 2410.13919`, `arxiv.org/pdf/2410.13919v2`, `alphaxiv.org/abs/…`; DOI in upper case or with a trailing `.`/`:`/`,`): normalisation in `citation_keys()`; Task 1 `test_key_normalisation`.
3. An unverifiable source sneaking into a report-bound doc (`sessionkind`, the Durand HAL paper): `test_unverifiable_not_in_report_docs`.
4. A "yes" flag on a number only seen in a secondary source (old ⚠️ items, Yin 83.28 %): the `verified` line must name what was read; "partial" lists what is still to check; Task 2 checks each by hand.
5. The test running on the victim, where `docs/` is not shipped: `skipUnless(os.path.isdir(DOCS))` on the repo class only; the parsing class still runs there.

---

## File Structure

- Create: `victim/tests/test_citations.py` — parser for the source list, key extraction from docs, the Done-when checks.
- Rewrite: `docs/literature-sources.md` — new machine-readable layout (below), notes only.
- Modify: `docs/lab-notebook.md` — "Block 9 verification log" and "Block 9 result" sections.
- Modify: `docs/story.md` (lines 19–22 "Closest work"), `docs/course-requirements.md` (items 2 and 7 status), `docs/dev/self-review-2026-12-02.md` (I17, I18), master plan status row 9.

### `docs/literature-sources.md` layout (parsed by the test)

```markdown
# Literature sources (Block 9, 2026-12-07)
<intro: notes not prose; flag meanings; checked date>

## Review papers
### N1. Reworr & Volkov (2024). LLM Agent Honeypot: Monitoring AI Hacking Agents in the Wild. arXiv.
- key: arxiv:2410.13919
- theme: llm-agent-detection
- verified: yes — 2026-12-07, arXiv abstract page: title, authors, v1 2024-10-17 / v2 2025-02-10, no venue; claim "8,130,731 attempts, 8 potential AI agents" is in the abstract
- <2–4 note bullets: what they did / found / for us>

## Comparison with our results
<table, Task 4>

## Methods references (not counted)
### M1. …   (same key/verified lines, no theme)

## Datasets (not counted)
### D1. …

## Checked, not cited
### X1. …  (verified: yes|partial|no — reason it is not cited)
```

`verified:` value is exactly one of `yes` (title, authors, year, venue and every claim we use were read at the source), `partial` (identity read at the source; named claims still to read in the body — listed after the dash), `no` (could not be read at the source; never cited in report-bound docs).

---

### Task 1: Citation check test

**Files:**
- Create: `victim/tests/test_citations.py`

**Interfaces:**
- Produces (module-level, used only by this test file):
  - `REPO`, `DOCS = REPO/docs`, `LIT = DOCS/literature-sources.md`
  - `SCAN_GLOBS = ("docs/**/*.md", "ml_study/*.md", "victim/logs/external/*/SOURCE.md")`
  - `REPORT_DOCS = ("docs/story.md", "docs/report.md", "docs/presentation.md", "docs/defense-prep.md", "docs/course-requirements.md", "docs/operator-results.md", "docs/dataset.md")`
  - `NEW_THEMES = {"llm-agent-detection", "ai-honeypots", "bot-vs-human", "reverse-turing", "defensive-injection"}`; review themes = `NEW_THEMES | {"baseline"}`
  - `ACADEMIC_HOSTS = ("repository.rit.edu", "projekter.aau.dk", "hal.science", "pmc.ncbi.nlm.nih.gov", "cseweb.ucsd.edu", "air.unimi.it", "iacis.org", "ceur-ws.org", "www.eecis.udel.edu", "peerj.com", "www.nature.com/articles", "link.springer.com", "reproducible.cs.princeton.edu", "github.com/kotivahdit")`
  - `citation_keys(text: str) -> set[str]`: `arxiv:NNNN.NNNNN` (from `arXiv 2410.13919`, `arXiv:…`, `arxiv.org/abs|pdf|html/…[vN]`, `alphaxiv.org/abs/…`; version suffix dropped), `doi:<lowercase>` (trailing `.,:;` stripped), `zenodo:<n>` (from `zenodo.org/record(s)/<n>` and `Zenodo <n>`), `url:<host/path>` for `ACADEMIC_HOSTS` (scheme, query and trailing `/.,` stripped). A DOI inside a `link.springer.com` URL yields both keys.
  - `parse_sources(text: str) -> list[dict]`: one dict per `### ` heading: `{"id", "section", "keys": set, "theme": str|None, "verified": "yes"|"partial"|"no"|None}`; `id` = heading text before the first `.`; `section` = the enclosing `## ` heading text.
  - `missing_keys(docs: dict[str, str], listed: set[str]) -> dict[str, list[str]]` (key → sorted doc paths).

- [ ] **Step 1: Write the tests** — class `CitationParsing` (pure strings), class `CitationRepo` (`@unittest.skipUnless(os.path.isdir(DOCS), "docs/ not shipped to the victim")`, and `@unittest.expectedFailure` on each of its 6 methods until Task 3)

```python
def test_key_normalisation(self):
    t = ("arXiv 2410.13919, https://arxiv.org/pdf/2410.13919v2 and https://www.alphaxiv.org/abs/2605.01962; "
         "doi:10.1038/S41597-026-08668-0: and https://zenodo.org/records/21260400 and Zenodo 6670113; "
         "https://repository.rit.edu/theses/12605, https://link.springer.com/article/10.1007/s10207-026-01221-5")
    self.assertEqual(citation_keys(t), {
        "arxiv:2410.13919", "arxiv:2605.01962", "doi:10.1038/s41597-026-08668-0",
        "zenodo:21260400", "zenodo:6670113", "url:repository.rit.edu/theses/12605",
        "url:link.springer.com/article/10.1007/s10207-026-01221-5", "doi:10.1007/s10207-026-01221-5"})

def test_parse_sources(self):
    s = parse_sources("## Review papers\n### N1. A (2024). T.\n- key: arxiv:2410.13919, doi:10.1/x\n"
                      "- theme: ai-honeypots\n- verified: partial — body numbers\n## Checked, not cited\n"
                      "### X1. B.\n- key: url:github.com/kotivahdit/sessionkind\n- verified: no — not found\n")
    self.assertEqual([e["id"] for e in s], ["N1", "X1"])
    self.assertEqual(s[0]["keys"], {"arxiv:2410.13919", "doi:10.1/x"})
    self.assertEqual((s[0]["section"], s[0]["theme"], s[0]["verified"]), ("Review papers", "ai-honeypots", "partial"))
    self.assertEqual((s[1]["section"], s[1]["verified"]), ("Checked, not cited", "no"))

def test_unlisted_key_is_reported(self):   # Review Focus 1
    self.assertEqual(missing_keys({"docs/x.md": "see arXiv 2410.13919 and arXiv 2611.12386"}, {"arxiv:2410.13919"}),
                     {"arxiv:2611.12386": ["docs/x.md"]})

# CitationRepo (real files)
def test_every_entry_has_key_and_flag(self):        # every entry: >= 1 key, verified in {yes, partial, no}
def test_review_count_between_20_and_30(self):      # entries in "Review papers": 20 <= n <= 30
def test_new_theme_at_least_8(self):                # review entries with theme in NEW_THEMES >= 8
def test_review_papers_are_verified(self):          # every review entry: verified in {yes, partial}; theme in review themes
def test_every_doc_citation_is_listed(self):        # missing_keys(SCAN_GLOBS files except LIT, union of all entry keys) == {}
def test_unverifiable_not_in_report_docs(self):     # each entry with verified "no": none of its keys in citation_keys(REPORT_DOCS text)
```

Failure messages print the offending dict/list, so a failing run is the to-do list.

- [ ] **Step 2: Run** (from `victim/`) `python -m unittest tests.test_citations -v` → `CitationParsing` errors (`NameError`).
- [ ] **Step 3: Implement `citation_keys`, `parse_sources`, `missing_keys` in the test file** (regexes as in the Interfaces block; a scratch prototype found 88 keys in `docs/` on 2026-12-07).
- [ ] **Step 4: Run** `python -m unittest tests.test_citations -v` → 3 OK + 6 "expected failure" (proves the repo checks are red on the current file); full suite `OK`.
- [ ] **Step 5: Commit** (`victim/tests/test_citations.py`; "Block 9: citation check test (I18); repo checks expected-fail until the list is rebuilt").

### Task 2: Verify every remaining citation at its source

**Files:**
- Modify: `docs/lab-notebook.md` (new section "Block 9 verification log (date)")

**Interfaces:**
- Consumes: the missing-key list (temporarily drop `expectedFailure` locally and run `test_every_doc_citation_is_listed`, or print `missing_keys(...)`).
- Produces: one log line per key: `key — title; authors; year; venue — yes/partial/no — claim checked / what is left`; Task 3 copies these into the `verified:` lines.

- [ ] **Step 1: Body checks for review papers** (read the PDF/HTML body, log the result):
  - N1 Reworr & Volkov: the ~1.5 s agent latency claim (notebook Block 2 research) and "a human can obey an injection".
  - N3 Trace: 2,028 sessions; leave-one-scaffold-out ~0.69 for ReAct scaffolds (notebook 2026-11-27).
  - N9 VelLMes: author list (page lists 4 names, caption says 6).
  - N12 Shamsi: "~0.1 % of Cowrie sessions with commands were human" (notebook Task 6) — in the body, or the attribution is dropped.
  - N16 Turing 1950: DOI `10.1093/mind/LIX.236.433`, volume/pages at the publisher page.
  - N19 Heckel & Weller: agents ignoring banner injections (search summary).
  - N21 Greshake: AISec '23 venue (ACM DL page).
  - Baseline: Denning 1987 DOI `10.1109/TSE.1987.232894`; Breiman 2001 DOI `10.1023/A:1010933404324`; Yin 2017 KDDTest+ 83.28 % / KDDTest-21 68.55 % in the paper's own table (IEEE Access, open access); Arp 2022 and Alahmadi 2022 USENIX pages; Tavallaee Fig. 4 values stay a student task (`partial`).
- [ ] **Step 2: Identity checks for methods/background keys** (arXiv abstract pages in batches of ~10): `1204.1935 1801.09386 1906.09687 2010.11748 2212.04281 2306.09335 2406.01652 2406.06671 2412.16264 2508.21669 2512.05069 2601.05813 2601.11868 2605.01962 2605.22324 2606.08649 2607.06605 2607.27143 2608.11275 2609.19241 2610.02869 2610.20658 2611.32899 2003.01218 2504.19855 2405.04760 2402.06664 2308.06782 2606.20910 2609.08093`, plus the non-arXiv keys (`air.unimi.it` NNSEQ 2021, `cseweb.ucsd.edu` Stefan & Yao 2011, `iacis.org` 2026, `pmc…PMC10499856` Kapoor & Narayanan 2023, `reproducible.cs.princeton.edu`, `www.eecis.udel.edu` comnet13, `ceur-ws.org/Vol-3962/paper42.pdf`, `peerj.com/articles/cs-2975`, `nature.com/articles/s41598-023-48845-4`, `doi:10.3390/network6020023`, `link.springer.com/…s10207-026-01221-5`). Where the notebook uses a key for a specific claim (2003.01218 "near-constant delays", 2504.19855 "heuristic labels over-flag humans", 2611.32899 "serial number AUC 0.99", 2610.20658 "one-feature screen", 2608.11275, 2607.27143, 2406.01652): check that claim in the abstract or body; `partial` if only the body could say, `no` if the page cannot be read.
- [ ] **Step 3: Datasets:** Švábenský `doi:10.1016/j.dib.2021.107398` + `zenodo:6670113`; `zenodo:21260400` (+ `doi:10.1038/s41597-026-08668-0`, `partial`: nature.com needs login); `zenodo:3687527`; `zenodo:7886743` (KeyRecs); Durand dataset GitHub repo (read in Block 4); `url:hal.science/hal-05559426` → `no` unless the student opens it in a browser and confirms title/authors/venue (ask once; the confirmation goes in the log).
- [ ] **Step 4: Unverifiable list:** `url:github.com/kotivahdit/sessionkind` (not found by search, 2026-12-07) and any key from Steps 1–3 that could not be read → `verified: no`.
- [ ] **Step 5: Commit** the notebook log ("Block 9: verification log for every cited source (I18)").

### Task 3: Rebuild `docs/literature-sources.md`

**Files:**
- Rewrite: `docs/literature-sources.md`
- Modify: `victim/tests/test_citations.py` (remove the 6 `expectedFailure` markers)

**Interfaces:**
- Consumes: Decisions table (N1–N22), the 8 baseline papers, Task 2 log.
- Produces: the layout above; IDs `N1…N22`, `B1…B8` (review), `M…` (methods), `D…` (datasets), `X…` (checked, not cited). Task 4 cites these IDs.

- [ ] **Step 1: Write the file.** "Review papers" order: the 5 new themes (in `NEW_THEMES` order above), then `baseline`. Per entry: heading with authors, year, title, venue; `key`, `theme`, `verified` lines; 2–4 note bullets (what they did / found / "for us"), using only numbers the `verified` line says were read. B1–B8 keep their existing bullets, minus "for us" lines that argue the dropped Isolation-Forest story. The 17 dropped old entries (Chandola, Buczak & Guven, Khraisat, Apruzzese, Ring, Liu IF, Zhang, Kim, Javaid, Shone, Sperotto, Hellemons, Javed & Paxson, Najafabadi, Lundberg, Wang 2020, Xu 2024; Greshake moves to N21) go to "Checked, not cited" with their key and old flag (`yes` where ✅, `partial` where ⚠️) and the reason "old log-window story (Block 9 decision 1)".
- [ ] **Step 2: Remove the 6 `expectedFailure` markers; run** `python -m unittest tests.test_citations -v` → 9 OK; full suite `OK` with 449 tests.
- [ ] **Step 3: Commit** ("Block 9: literature-sources rebuilt: 30 review papers (22 new-theme, 8 baseline), methods/datasets/checked lists, verified flag per source (I17, I18)").

### Task 4: Comparison table and report-bound docs

**Files:**
- Modify: `docs/literature-sources.md` (section "Comparison with our results"), `docs/story.md:19-22`, `docs/course-requirements.md` items 2 and 7

- [ ] **Step 1: Comparison table** — columns `Work | Setting | Classes | Signal | Their result (verified) | Ours | Our source`. Rows: N1 (SSH honeypot in the wild; injection + timing; 8 of 8.1 M), N11 (Cowrie, 3 automation levels; macro F1 0.809, human LOO F1 0.732), N3 (agent family attribution; 0.981 / 0.815 unseen scaffold), N2 (harness 92 %, model 90 %), N4 (web, human/bot/agent; binary MLP calls 39.1 % of agents human), N18 (Mantis > 95 %), N20 (AgentShield 0 false alarms / 485), B5/B7/B8 (NSL-KDD KDDTest+ accuracies vs `ml_study/results.md`). "Ours" cells name the exact source and metric (e.g. "macro F1 + 95 % CI — `docs/operator-results.md` (Block 5)", "held-out framework score — Block 5", "humans blocked without bait — `docs/benchmark.md` (Block 8)"); NSL-KDD rows carry our numbers from `ml_study/results.md` now. Under the table, 3–5 bullets phrased as questions for the student (e.g. "Their labels come from heuristics, ours from the login account: what does that buy and cost?"), not answers.
- [ ] **Step 2: `docs/story.md` "Closest work"**: replace "(pending Block 9 verification)" with the checked references by ID (N1, N11, plus N4 for the 3-class argument); drop any claim the Task 2 log did not confirm.
- [ ] **Step 3: `docs/course-requirements.md`**: item 2 status → "30 sources checked (22 on the new themes), notes in `literature-sources.md`; prose: student"; item 7 → "comparison table in `literature-sources.md`; our numbers from Blocks 5/8".
- [ ] **Step 4: Run** `python -m unittest tests.test_citations -v` → 9 OK, and `grep -n "pending Block 9" docs/story.md` → no output.
- [ ] **Step 5: Commit** ("Block 9: ours-vs-theirs table; story and course status point at the checked list").

### Task 5: Close the block

**Files:**
- Modify: `docs/dev/self-review-2026-12-02.md` (issues 17, 18), `docs/dev/superpowers/plans/2026-12-02-remake-master-plan.md` (status row 9), `docs/lab-notebook.md` ("Block 9 result")

- [ ] **Step 1: Done-when checks** (all must hold):
  - `python -m unittest tests.test_citations -v` → 9 OK (20–30 review, ≥ 8 new-theme, flag per source, no unlisted citation in any doc, no unverifiable source in report-bound docs).
  - Full suite from `victim/` → `OK`.
  - Every entry body in `literature-sources.md` is bullets, no review paragraphs (manual read).
- [ ] **Step 2:** mark I17 `FIXED <Task 3 commit>` and I18 `FIXED <Task 1–3 commits>` in the self-review; tick Block 9 with a link to this plan; notebook "Block 9 result": counts per theme, keys checked yes / partial / no, corrections found (attributions dropped or changed), what the student still has to read (Tavallaee Fig. 4, every `partial` item).
- [ ] **Step 3: Commit** ("Block 9 closed: I17, I18 fixed").

## Out of scope

- Review prose, citation style (IEEE) and the report's reference list: the student (story.md writing timeline).
- Our numbers in the comparison table: Block 5 (`docs/operator-results.md`), Block 8 (`docs/benchmark.md`); Block 10's numbers pack copies them.
- Editing old notebook entries: the notebook is a dated log; corrections are written once in "Block 9 result" and in the source list.
- Stale non-literature content of `docs/report.md`, `defense-prep.md`, `presentation.md`: Block 10 (I16).

## Finding coverage

| Finding | Task | Check that fails without the fix |
|---|---|---|
| I17 literature mismatched | 3 (list rebuilt around the 5 new themes), 4 (comparison) | `test_new_theme_at_least_8`, `test_review_count_between_20_and_30` (expected-fail on today's file: 0 entries parse) |
| I18 unverified citations | 1 (checker), 2 (verification log), 3 (flags) | `test_every_doc_citation_is_listed` (~60 keys missing today), `test_every_entry_has_key_and_flag`, `test_unverifiable_not_in_report_docs` |

## Self-review (anti-shortcut checklist)

- Every finding has a task and a check that is red today (Task 1 Step 4 shows 6 expected failures).
- Nothing is "fixed by documenting" except the `partial` flags, which are limits of what could be read; each names what is left, and "Block 9 result" lists them for the student.
- No step says "update/improve/handle" without the exact change: Task 4 names the lines and their new content; Task 3 names every ID.
- Live evidence: the Task 2 log records the page read per key and the date.
