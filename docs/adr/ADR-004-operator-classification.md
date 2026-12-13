# ADR-004: Classify the session operator (human / script / AI agent)

**Status:** accepted · **Date:** 2026-12-09 · **Builds on:** ADR-003 (the AI decides). The log-window attack detector of ADR-003 stays as the foundation; this ADR adds the project's current main study, which classifies who is operating a logged-in SSH session.

## Context

ADR-003 answers "is this IP attacking?" from log windows. It does not answer a different and more useful question once someone is already logged in with a working credential: who is at the keyboard? A stolen-credential bot and an AI agent both log in cleanly, so the failed-login rules and the anomaly detector never see them. We also wanted a question the course rubric fits directly: a supervised classification problem with a labelled dataset and standard metrics.

Two facts shaped the design:

1. **The label must not leak.** If the class were derived from anything the model reads, the scores would be circular. So the label comes from the login account (which lab account, or which external dataset), never from a feature.
2. **A wrong block on a human is the worst outcome.** The system must be able to block automation and still, as a hard rule, not lock out a real person on the model's say-so alone.

## Decision

- **Three classes:** `human`, `script`, `ai_agent`. The label is assigned by account, not by the model.
- **Features per session** (standard library only): command timing and gaps, typing rhythm where a pty is present, command style, and session shape (bait is a separate rule, not a model input). Some are hard to fake (a script never types); timing alone is fakeable, so it is never used alone.
- **Models compared:** decision tree, Gaussian Naive Bayes, KNN, random forest, scored by leave-one-group-out cross-validation so no session helps score its own group. Parameters and full tables are in `docs/operator-results.md`.
- **Deployed model: Gaussian Naive Bayes** — the simplest of the models that tie at the top. Macro F1 0.952 [0.913–0.982]; random forest ties within the interval (difference CI [-0.018, 0.073]), so we ship the simplest rather than claim a single best.
- **Two-key block policy.** The system blocks on the model alone only when two independent signals agree: the full classifier and a typing-free timing-only model. If `human` is in the prediction set, the session goes to review instead of a block. Only bait or a honeytoken blocks regardless. The block threshold is 0.500, set from our own typed human sessions plus a margin.

## Why

- Classifying the operator targets the gap ADR-003 leaves (clean logins) and maps straight onto the course's "supervised classification with metrics" requirement.
- Labelling by account removes the circularity that an inferred label would introduce, so every reported score is out of sample.
- The two-key rule plus review-on-"human" encodes the safety requirement in the policy itself, rather than trusting a single model not to misfire on a real person.

## Consequences

- **Measured result** (`docs/operator-results.md`, leave-one-group-out): macro F1 0.952, accuracy 0.933, ROC-AUC 0.968; per-class F1 human 1.000, script 0.936, ai_agent 0.921. In the out-of-fold live-policy replay, 0 of 9 real typed human sessions were blocked.
- **Generalisation:** held-out AI frameworks the model never trained on were still called automation most of the time (mini-swe-agent 18/24, hackingBuddyGPT 50/51), and two external human datasets were called human 626/839 and 345/352.
- **Known limits:** the lab dataset is small; only two AI frameworks; human sessions are mostly our own typing plus two external sets; a person who pastes every command can look like automation (1 of 9 in the pasted stress test); a shared NAT address gets one verdict. These are listed in `docs/operator-results.md` (§9) and `docs/dataset.md`.
- The ADR-003 attack-detection pipeline is unchanged and still runs; this classifier is an additional layer, not a replacement.
- The synthetic AI-impact study (`docs/ai-impact.md`) is kept but labelled synthetic and is not a headline result.
