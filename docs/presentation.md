# Presentation outline (Skynet)

A slide-by-slide outline for about 10 minutes. Each slide lists what goes on it; write the slide text in your own words. Numbers are tagged with their source in `docs/numbers-pack.md`. Figures are in `docs/figures/`.

## Slide 1 — Title

- **Skynet**: a reverse Turing test for SSH.
- Your name, Artificial Intelligence course, 2026.
- One line: the repo is `sentinelai`, the product is Skynet.

## Slide 2 — The problem

- Servers are attacked constantly, now by scripts and AI agents, not just people.
- The common defence (fail2ban) only watches failed logins, so a bot or agent with the right password is invisible to it.
- Nobody is deciding, during a session, who is actually typing.

## Slide 3 — The idea

- A reverse Turing test: watch an SSH session and decide human, script, or AI agent.
- Block automation and anyone who touches bait; never block a real person on the model alone.
- The label for training comes from the login account, not from guesswork, so there is no circular labelling.

## Slide 4 — How it works

- Pipeline: capture the session, build features, classify, combine evidence per source IP, decide (block / review / allow), act on the firewall, explain on the dashboard.
- A human stays in the loop for anything that might be a person.

## Slide 5 — The AI

- Detect, decide, explain. The classifier decides who is typing; an LLM only explains and answers questions and does not block anything.
- This is the agent pattern (perceive, decide, act) and the reverse Turing test (the system is the interrogator).

## Slide 6 — What we measure (features)

- Command timing and gaps, typing rhythm where a pty is used, command style, session shape. Bait is a separate rule, not a model input.
- The hard-to-fake idea: automation never types, so a "typed line" signal is hard for a script to forge. Timing alone can be faked, so we do not rely on it alone.

## Slide 7 — Results (the key slide)

- Macro F1 0.952 [0.913 to 0.982], accuracy 0.933, ROC-AUC 0.968 (numbers-pack: main model).
- Per-class F1: human 1.000, script 0.936, ai_agent 0.921.
- Figures: `docs/figures/operator_models.png` (model comparison), `docs/figures/operator_confusion.png` (confusion matrix).
- Honest line: the tree and simple models tie within the interval; we deploy the simplest (gaussian Naive Bayes).

## Slide 8 — Does it generalise?

- Held-out AI frameworks the model never trained on: mini-swe-agent called automation 18/24, hackingBuddyGPT 50/51 (numbers-pack: generalisation).
- External human datasets the model never saw: called human 626/839 and 345/352.

## Slide 9 — Safety

- 0 of 9 real typed human sessions blocked in the out-of-fold policy replay (numbers-pack: safety).
- The two-key rule: block only when the full model and a typing-free timing model agree; "human" in the set goes to review.
- The honest edge: a person who pastes every command can look like automation (1 of 9 in the pasted stress test).

## Slide 10 — Versus fail2ban, and the block that works

- Same attacks, two passes: fail2ban bans the password-guessing burst but misses the right-password bot and the agent; Skynet catches those by behaviour and does not block a person (numbers-pack: benchmark).
- A block now ends the open session: before, 3/3 agent runs resumed after expiry; after, 3/3 closed.

## Slide 11 — Demo

- Switch to the dashboard (live on the desktop, or the recorded video, or replay on the laptop).
- Show an AI session's belief rising, the block with its reasons, the self-check, and a human session going to review.
- Ask the assistant "why was session X blocked?" and show the cited ids.

## Slide 12 — Limits and future work

- Small lab dataset; two AI frameworks; mostly our own typed humans plus two external sets; pasted-command edge case; one verdict per shared IP.
- Future: feed analyst review decisions back as labels (active learning); more frameworks and real-world data.

## Slide 13 — Conclusion

- Answer to the question: a model can tell human, script, and AI agent apart on lab data well enough to block automation while leaving humans alone, and the live policy is built so a person is never blocked on the model alone.
- Restate the contribution: a live, safe response plus an honest evaluation, not a new blocking tool.

---

## Demo script and likely questions

The exact demo commands and the Q&A are in `docs/defense-prep.md`.
