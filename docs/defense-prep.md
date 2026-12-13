# Defense prep: demo script and likely questions

Speaking notes for the presentation. Say them in your own words. Every number here has a row in `docs/numbers-pack.md`; if you change a number, change it there first.

## 1. Before you present

- [ ] Tests pass: `cd victim && python -m unittest discover -s tests` gives `OK` with about 27 skipped and 1 expected failure.
- [ ] The demo runs: `python victim/dashboard.py --demo`, then open http://127.0.0.1:8787/ .
- [ ] The demo video is recorded (desktop, driven by `bash deploy/demo-shots.sh`).
- [ ] The laptop has been checked once with `--demo` on class Wi-Fi.
- [ ] Figures ready as a fallback: `docs/figures/operator_models.png`, `operator_confusion.png`, and the dashboard screenshot `docs/figures/dashboard_session.png`.

## 2. The 90-second story

Skynet watches an SSH session after login and decides who is typing: a human, a plain script, or an AI agent. It is a reverse Turing test. The question is not "is this a human pretending to be a machine", it is "is this a machine pretending to be a human", and the point is to block automated intruders while never locking out a real person.

Why it matters: AI agents now run intrusions on their own. Tools like fail2ban only watch failed logins, so a bot or an agent that already has a stolen password walks straight in. Skynet judges behaviour during the session, so it can catch those.

The one result to lead with: on lab data, the model tells the three classes apart with a macro F1 of 0.952, and in the live-policy replay it blocked 0 of 9 real typed human sessions while still blocking the automation.

## 3. The demo

Live (desktop, `bash deploy/demo-shots.sh`), or the recorded video:

1. The lab check passes (`bash deploy/lab-check.sh`).
2. An AI agent attacks from Kali. On the dashboard, its belief rises command by command.
3. It touches bait. Skynet blocks it, shows the reasons, and the self-check is ok.
4. A real person types from a non-whitelisted address. Skynet sends it to review and does not block it.
5. A scripted bot runs. Skynet blocks it.

On the laptop (replay, no VMs): `python victim/dashboard.py --demo`, then ask the assistant "why was session X blocked?" and show the cited session, command, and action ids.

## 4. Headline numbers

All from `docs/numbers-pack.md`.

- The model: macro F1 0.952 [0.913 to 0.982], accuracy 0.933, ROC-AUC 0.968. Per-class F1: human 1.000, script 0.936, ai_agent 0.921.
- Which model: gaussian Naive Bayes is deployed. Random forest scores about the same (the confidence intervals overlap, difference CI [-0.018, 0.073]), so the honest line is "the tree and simple models tie, and we ship the simplest."
- Safety: 0 of 9 real typed human sessions were blocked in the out-of-fold policy replay. The human error rate out of sample is 0 of 9 [0.0 to 33.6 %].
- Held out: an AI framework the model never trained on (mini-swe-agent) was still called automation in 18 of 24 sessions; hackingBuddyGPT in 50 of 51.
- External humans (people the model never saw, from two public datasets) were called human 626 of 839 and 345 of 352.
- Reconnecting does not help the attacker: splitting into one-command connections, Skynet blocks 95 of 97 when it joins them per source IP, against 28 of 97 if it judged each connection alone.
- Versus fail2ban, on the same attacks: fail2ban bans the fast password-guessing burst but is blind to a bot or agent that logs in with the right password. Skynet catches those by behaviour and still never blocks a person.
- A block now ends the attacker's open session: before the fix, 3 of 3 agent runs came back after the block expired; after it, 3 of 3 were closed.

## 5. Likely questions

**Why this project? Is it needed?**
Automated and AI-driven intrusions are common, and the usual defence only looks at failed logins. Nothing there answers "who is at the keyboard once they are in." That is the gap Skynet fills in a small, testable way.

**What already exists?**
fail2ban and similar tools ban IPs after repeated failed logins. There is research on telling bots from humans in honeypot logs, and on LLM-agent honeypots (the closest is Palisade's LLM Agent Honeypot, which uses reply timing and injections to separate agents). The verified sources and an "ours vs theirs" table are in `docs/literature-sources.md`. What is different here is a live response that is built never to block a human, tested in a closed lab where every label is known.

**Which model is the most accurate?**
By macro F1, gaussian Naive Bayes (0.952) and random forest (0.939) tie within the confidence interval, and the decision tree is close behind. We deploy the simplest of the ones that tie. The full table with confidence intervals is in `docs/operator-results.md`.

**How does this show agent types, AI, and the Turing test?**
It is an agent in the perceive, decide, act sense: it reads the session, judges it, and acts on the firewall, with a human kept in the loop for anything that might be a person. It is a reverse Turing test because the system is the interrogator deciding machine-or-human from behaviour. The classes are human, script, and ai_agent, so "which kind of agent" is the actual output.

**What AI and machine-learning concepts are used?**
Supervised classification (decision tree, Naive Bayes, KNN, random forest) on hand-built features from each session, leave-one-group-out cross-validation so no session helps score its own group, a calibrated decision threshold, and an LLM used only to explain and answer questions (never to decide). The older log-window work (Isolation Forest plus random forest, ADR-003) is background in the system description.

**How would the model behave if the data changed?**
We tested exactly that. Held-out AI frameworks and external human datasets the model never trained on still land mostly on the right side (see the numbers above). It is honest that the lab dataset is small, so a very different attacker or a much faster typist could move the numbers; that is in the limits.

**What about the future and continuous learning? Will it go stale?**
The model is retrained from data, so a new dataset retrains it in one command (`python victim/operator_train.py`). The natural next step is to feed the analyst's review decisions back as new labels (active learning), which is noted as future work, not built.

**What are the risks, gaps, and challenges?**
Small lab dataset; only two AI frameworks; the human sessions are mostly our own typing plus two external sets; a person who pastes every command can look like automation (1 of 9 in the pasted stress test); one shared NAT address gets one verdict. All of these are written down in `docs/operator-results.md` (section 9) and `docs/dataset.md`.

**Did you have a data-leakage problem?**
The label comes from the login account, not from anything the model reads, so the account cannot leak into a feature. Every reported number is out of sample (leave-one-group-out). The threshold is set from our own typed sessions, which is why the pasted and external-human rows are reported as a stress test, not a clean held-out test.

**Why two keys before a block, and why never block a human on the model alone?**
Early on, the model would block anyone without typing features, so a real person who pasted could be blocked. The rule now needs two independent signals (the full model and a typing-free timing model) to agree, and if "human" is in the prediction set it goes to review instead of a block. Only bait or a honeytoken blocks regardless.

**Your model says 100 % on almost everything. Can you trust its probabilities?**
No, and we measured it. Naive Bayes is known to push its scores to 0 or 1. Out of sample, it averages 1.000 confidence while it is right 93.3 % of the time, and all 11 of its mistakes (AI agents it called scripts) come at 99 % or more. The split that matters for blocking, automated versus human, is clean. That is why the block threshold is set on real out-of-fold human sessions instead of reading the probability as a chance. Table and reliability diagram: `docs/operator-results.md` §1, "Calibration of the probabilities".

**What did the teacher say about the project?**
(Fill this in with the teacher's actual feedback before the defense.)

## 6. Do not claim these

- Do not use any "attacks blocked rose from X to Y" headline from the old synthetic study. That number is in `docs/ai-impact.md` only, and it is labelled synthetic because its attack generators match the rules.
- Do not say "random forest is the best model." The tree and simple models tie within the interval.
- Do not say "zero humans are ever blocked." Say 0 of 9 in the replay, with the confidence interval, and mention the pasted-command edge case.
- Do not list four classes. There is no separate owner label any more; the three classes are human, script, and ai_agent, and the owner's own typed sessions count as human.
