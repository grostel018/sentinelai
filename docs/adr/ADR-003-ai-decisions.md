# ADR-003: The AI decides grey-zone attacks (detect → decide → explain)

**Status:** accepted · **Date:** 2026-10-24 · **Changes:** the "ML is advisory and never blocks" rule from ADR-002 and the first ML milestone

## Context
Until now the ML (an Isolation Forest) only raised advisory alerts and the LLM only wrote a generic paragraph per incident type. Neither changed what Skynet *did*: every block came from a rule. For an "AI for intrusion detection" project, the AI has to make the detection, the decision, or the explanation measurably better. Two facts from the calibration run on 2026-10-24 shaped the design:

1. **"Unusual" is not "malicious".** Replayed through the live detector, 23 of 37 normal long admin sessions were flagged as anomalous. A block rule on the anomaly score alone would have locked out real users, while stealth attacks peaked at risk 0.87 and would have slipped under a 0.9 threshold. The anomaly score cannot separate the two.
2. **Window length decides what the live detector can see.** With 60–180 s between attempts, very slow brute force never filled the 120 s window, so the live system missed it even though the model could separate it offline. A naive 900 s window then flagged *every* normal admin session (200/200), because the model had only learned short normal sessions.

## Decision
Three roles, each measurable:

- **Detect: Isolation Forest** trained on normal traffic only, scoring each IP over two windows: 120 s over all events, and 900 s over SSH authentication events only. It is trained on both views of normal traffic, including long admin sessions, so a long window means the same thing at training time and at runtime.
- **Decide: Random Forest** trained on labelled benign and attack windows, giving P(attack) for each IP the detector flags. The responder then applies:
  - rule incidents → rules decide, as before;
  - `ml_anomaly` with P(attack) ≥ threshold → **the AI blocks for 120 s only**, so a wrong block heals itself (the helper also caps every block at 3600 s);
  - `ml_anomaly` below the threshold → **review**: shown to a human, no block;
  - an IP in review is re-evaluated, and escalates to a block as soon as its P(attack) crosses the threshold.
- **Explain: feature attribution plus the LLM.** Each ML alert lists the features furthest from normal traffic (z-scores against the benign training data). The LLM receives the decision, who made it, and the names of those features, still without any raw log text, and explains what happened, why it looks malicious, and what was done.

**Threshold calibration.** Validation traffic (seed 2, never used for training or testing) is replayed through the live detector. The threshold is the highest P(attack) that any normal-traffic alert received, plus 0.05: 0.875 in the current model. "Do not block normal users" is therefore measured on held-out data, not assumed.

**Lesson from real data: detector and decider learn different "normal".** The first version (threshold 0.571) blocked the real human in `benign-02.log`, who mistyped a password four times, because the synthetic users only ever made one typo. A typo-streak pattern was added, but only to the decider's training data. Added to the detector's as well, it taught the detector that repeated failures are normal and blinded it to the real slow brute force. The detector is meant to over-flag (it flags 58% of typo streaks); the decider sorts them out.

## Why
- A two-stage design (anomaly detection, then supervised classification) is a standard hybrid in the IDS literature. It keeps the anomaly detector's ability to notice unseen attack styles and adds a classifier that knows what attacks look like.
- Short AI blocks combined with review for uncertain cases limit the cost of a mistake. A wrong AI block costs a normal user two minutes; an uncertain case costs nothing until a human looks at it.
- The LLM never decides. It cannot be prompt-injected into blocking or unblocking anyone, because it never sees attacker text and its output is never executed.

## Consequences
- **Measured result on synthetic data** (`docs/ai-impact.md`, a seeded synthetic test of 700 attacks and 1000 normal users never seen in training; later labelled synthetic and dropped as a report headline, because its attack generators match the rules — see ADR-004): the AI layer blocked substantially more of the attacks than the rules alone, 9 of 1000 normal users were blocked for 2 minutes each, and 287 of 1000 were sent to review, which is the analyst workload this design costs.
- An attack style the classifier has never seen is more likely to go to review than to be blocked automatically. `ai_impact.py` measures this with a leave-one-attack-type-out test: very slow brute force left out of training is still detected 100% of the time but blocked only 2% of the time. That is the intended failure direction.
- Model files from the first milestone (version 1) still load but have no classifier, so the AI only reviews and never blocks. Run `python3 victim/ml_train.py` to retrain.
- Rules-only and advisory-only operation remain one flag away: `--no-ml` and `--no-ai-decisions`. This is also how the difference is demonstrated.
