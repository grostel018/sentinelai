# Course requirements — MANDATORY checklist

*Source: the AI course (Yapay Zekâ dersi) submission, report and presentation rules.
Submit by email: **yapayzekaproje80@gmail.com** — report + source code + presentation.
Grading = report content + experimental work + results + command of the topic in the defense.*

This file is the authoritative tracker. Everything below is **mandatory** unless marked optional.

Status key: ✅ done · 🟡 partial · ❌ not started

---

## A. Presentation content (8 required items)

- [ ] **1. Research question & aim** — the problem, the research question, the goal. 🟡 *(have the contribution/aim; finalize wording)*
- [ ] **2. Literature review of 20–30 academic papers** — summarize their methods and findings. 🟡 **26 sources found and noted** in [`literature-sources.md`](literature-sources.md) (citations checked; ⚠️ numbers still to check in the PDFs). The student writes the review prose.
- [x] **3. Algorithms used + why** — ✅ NSL-KDD study compares Random Forest, Logistic Regression, Linear SVM, Isolation Forest (`ml_study/`).
- [x] **4. Dataset introduction** — ✅ NSL-KDD: source, 41 features, 125,973/22,544 samples, class distribution, descriptive stats (mean/median/mode), graphs (`ml_study/results.md`, `figures/`).
- [x] **5. Model selection & parameters** — ✅ documented in `ml_study/results.md` (hyperparameters per model).
- [x] **6. Experimental results** — ✅ Accuracy/Precision/Recall/F1/ROC-AUC for all 4 models + ROC curves, confusion matrices, comparison chart (`ml_study/`).
- [ ] **7. Comparison with literature** — compare our results to the reviewed papers. 🟡 Comparison tables (NSL-KDD numbers + design comparison) drafted in [`literature-sources.md`](literature-sources.md); the student writes the discussion.
- [ ] **8. General evaluation & conclusion** — answer to the research question, key findings, strengths, limitations. ✅ *(have it)*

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

## Work plan (priority order, for ~end of October)

1. **Multi-model ML study + dataset statistics** — add supervised classifiers (e.g. Random Forest, Logistic Regression, SVM) alongside Isolation Forest; report Accuracy/Precision/Recall/F1/ROC-AUC; add dataset descriptive stats + class-distribution and feature graphs. → satisfies A3, A4, A5, A6. *(Claude can build.)*
2. **Literature review (20–30 papers)** — gather and summarize real sources (IDS, anomaly detection, Isolation Forest, SSH brute-force ML, LLM-for-security). → A2, A7, B11, B14. *(Claude gathers sources; **student writes**.)*
3. **Academic report** — restructure into sections 9–16 with references and the literature comparison. *(Claude scaffolds; **student writes the prose** — constraint C.)*
4. **Presentation** — build around the 8 items in section A.
5. *(Optional, only if time remains: Docker one-command demo; third-party log-generator for independent-dataset validation.)*

## Decisions still needed from the student

- **Q1 / Q6 (supervisor):** the department's exact report format/rules, and confirmation that an ML scorer + LLM assistant satisfies the required AI component.
- The assigned presentation date.
