# Course requirements — MANDATORY checklist

*Source: the AI course (Yapay Zekâ dersi) submission, report and presentation rules.
Submit by email: **yapayzekaproje80@gmail.com** — report + source code + presentation.
Grading = report content + experimental work + results + command of the topic in the defense.*

This file is the authoritative tracker. Everything below is **mandatory** unless marked optional.

Status key: ✅ done · 🟡 partial · ❌ not started

---

## A. Presentation content (8 required items)

- [x] **1. Research question & aim** — the problem, the research question, the goal. ✅ *Can an AI agent analysing SSH logs and sessions recognise who an intruder is (human, script or AI agent) and choose a response for each — blocking automated attackers and bait-touching humans automatically — without ever locking out the legitimate owner?* Aim, claims and section map: [`story.md`](story.md).
- [ ] **2. Literature review of 20–30 academic papers** — summarize their methods and findings. 🟡 **30 sources checked (22 on the new themes, 8 baseline)**, notes in [`literature-sources.md`](literature-sources.md) with a verified flag each (Block 9; `partial` items still to read in the paper). Prose: the student.
- [ ] **3. Algorithms used + why** — ✅ data done, prose the student's: the operator study uses 3 classes human/script/ai_agent with decision tree / Naive Bayes / KNN / random forest (`docs/operator-results.md`, ADR-004). The NSL-KDD study (Random Forest, Logistic Regression, Linear SVM, Isolation Forest, `ml_study/`) stays as a baseline section.
- [ ] **4. Dataset introduction** — ✅ data done, prose the student's: our lab session dataset is documented in `docs/dataset.md`. NSL-KDD stats (`ml_study/results.md`, `figures/`) stay as a baseline section.
- [ ] **5. Model selection & parameters** — ✅ data done, prose the student's: in `docs/operator-results.md` (§1). NSL-KDD hyperparameters stay in `ml_study/results.md` as a baseline section.
- [ ] **6. Experimental results** — ✅ data done, prose the student's: Accuracy/Precision/Recall/F1/ROC-AUC, out-of-sample (leave-one-group-out), in `docs/operator-results.md`; every headline number maps to its source in `docs/numbers-pack.md`. NSL-KDD results (`ml_study/`) stay as a baseline section.
- [ ] **7. Comparison with literature** — compare our results to the reviewed papers. 🟡 Comparison table "ours vs theirs" in [`literature-sources.md`](literature-sources.md) (Block 9); our numbers from Blocks 5/8 (NSL-KDD rows already filled); the student writes the discussion.
- [ ] **8. General evaluation & conclusion** — answer to the research question, key findings, strengths, limitations. 🟡 The findings, strengths and limits are in `docs/operator-results.md` (§9) and `docs/story.md`; the student writes the conclusion prose.

## B. Project report — academic structure (mandatory sections)

- [ ] **9. Abstract** — aim, method, key results.
- [ ] **10. Introduction** — problem definition, research question, importance.
- [ ] **11. Literature Review** — review and compare related work (ties to A2).
- [ ] **12. Experimental Methods** — dataset, preprocessing, algorithms, parameters, experimental process.
- [ ] **13. Results** — tables and graphs.
- [ ] **14. Discussion** — interpret findings and compare with the literature.
- [ ] **15. Conclusion** — overall evaluation, limitations, future work.
- [ ] **16. References** — academic sources, correctly cited.

*(We have most technical content in `docs/report.md`; it must be restructured into these sections and, critically, rewritten in the student's own words — see C.)*

## C. Originality & AI-use (HARD constraint)

- [ ] **Turnitin similarity + AI-detection: AI-generated proportion must not exceed 40%.**
- **This means the report prose must be written by the student, in their own words.** The AI-written drafts in this repo are *reference material and scaffolding only* — do not submit them verbatim. Correct citations and the student's own contribution are required, and the student must be able to defend every part orally.

## D. Presentation & defense

- [ ] Present on the assigned day/time; master the methods, dataset, and results. Demo script, headline numbers and likely Q&A: [`defense-prep.md`](defense-prep.md).
- [ ] Be ready for questions (possibly with İsa Hoca present).
- [ ] Grading weighs report + experiments + results + presentation performance together.

---

## Work plan

See [`story.md`](story.md) "Writing timeline" and the status table in [`dev/superpowers/plans/2026-12-02-remake-master-plan.md`](dev/superpowers/plans/2026-12-02-remake-master-plan.md).

## Decisions still needed from the student

- **Q1 / Q6 (supervisor):** the department's exact report format/rules, and confirmation that an ML scorer + LLM assistant satisfies the required AI component.
- Scope: free (no approval needed, student 2026-12-02); [`teacher-message.md`](dev/teacher-message.md) is an optional courtesy note. Presentation date is known: Thu 2026-12-17 15:15.
