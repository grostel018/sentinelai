# Skynet — report skeleton

> **Skeleton only. The student writes all prose** (Turnitin AI-detection must stay under 40%, so the words must be your own). This file lists what each section should contain and points at the data behind it. All numbers come from `docs/numbers-pack.md`. A starter draft you can rewrite in your own words is in `docs/dev/report-draft.md`.

Section numbers follow the course checklist in `docs/course-requirements.md` (items 9–16).

## 9. Abstract

- What goes here: the question, the method in one line, the two or three headline numbers.
- Pointers: `docs/story.md` (question, hero result); `docs/numbers-pack.md` (macro F1 0.952, safety 0/9).

## 10. Introduction

- What goes here: the problem, the research question, why it matters.
- Pointers: `docs/story.md` ("Research question and aim"); notes list "why this project / what is already done".

## 11. Literature review

- What goes here: summaries of 20–30 papers; the themes (LLM-agent detection, AI honeypots, bot vs human sessions, reverse Turing tests, defensive injection) and the IDS baseline.
- Pointers: `docs/literature-sources.md` (verified sources, one line each, with the "ours vs theirs" table).

## 12. Experimental methods

- What goes here: lab setup; capture; the three classes and labels by account; the features and why; the models (decision tree, Naive Bayes, KNN, random forest) and their parameters; leave-one-group-out cross-validation; the operator study as the main study; NSL-KDD as a short baseline; ADR-003 log-window ML as background.
- Pointers: `docs/dataset.md`; `docs/operator-results.md` (§1 hyperparameters); `docs/adr/ADR-004-operator-classification.md`; `ml_study/results.md` (NSL-KDD); `docs/adr/ADR-003-ai-decisions.md`; `docs/code-tour.md`.

## 13. Results

- What goes here: the model scores table with confidence intervals; per-class F1; ROC-AUC; the confusion matrix; held-out framework and external-set scores; the live-policy safety numbers; the fail2ban comparison; the NSL-KDD baseline table.
- Pointers: `docs/operator-results.md` (§1, §4, §6, §10); figures `docs/figures/operator_models.png`, `operator_confusion.png`, `operator_importance.png`; `docs/benchmark.md`; `ml_study/results.md`; `docs/numbers-pack.md` for every number.

## 14. Comparison with the literature (discussion)

- What goes here: our numbers against the reviewed papers; which model is most accurate and why the simplest tying model is deployed; how the model behaves on data it never trained on; the limits.
- Pointers: `docs/literature-sources.md` ("ours vs theirs"); `docs/operator-results.md` (§4, §6, §9 limits); notes list "which model is more accurate / behaviour if the data changes".

## 15. General evaluation and conclusion

- What goes here: the answer to the research question; key findings; strengths; limitations; future work (active learning from analyst reviews, more frameworks, real-world data); a short plain-language recap.
- Pointers: `docs/story.md` (conclusion); `docs/operator-results.md` (§9); notes list "future and continuous learning / final recap".

## 16. References

- What goes here: the verified sources only, in the course's citation style.
- Pointers: `docs/literature-sources.md`.
