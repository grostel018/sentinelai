# Skynet — starter draft (REWRITE BEFORE SUBMISSION)

> **This is a working draft, not for direct submission.** Turnitin checks for AI-written text, so you must rewrite every section in your own words before it goes in the report. Use this as a starting point: the facts and numbers are correct (they come from `docs/numbers-pack.md`), but the phrasing is a draft. Change the wording, add your own voice, and cut anything you would not say yourself.

## 9. Abstract

This project asks whether a program can watch an SSH session and work out who is behind it: a person, a plain script, or an AI agent. I built a small system, called Skynet, that does this in a closed lab and then decides what to do about it, blocking automated attackers while trying never to block a real person. On the lab data the classifier reaches a macro F1 of about 0.952 across the three classes, and in the replay of the live policy it blocked none of the nine real typed human sessions while still blocking most of the automation. The report describes the lab, the dataset, the features, the models I compared, and an honest set of limits.

## 10. Introduction

Any server that is reachable online gets attacked all the time. Most of that traffic is automated, and more of it now comes from AI agents that can run a whole attack on their own. The usual defence, a tool like fail2ban, only counts failed logins, so an attacker who already has a working password walks straight past it. What no common tool does is ask a simpler question once someone is logged in: is this a person typing, or a machine?

That question is the idea behind Skynet. It is a reverse Turing test. Instead of a human judging whether a machine seems human, the system judges whether whoever is in the session is a human, a script, or an AI agent, and it uses that judgement to decide how to respond. My research question is whether this can be done accurately enough to block automation without ever locking out a real user, and I test it in a lab where I know the true answer for every session.

## 11. Literature review

(Write this from `docs/literature-sources.md`, which has the verified sources and a table comparing their results to mine. Group the papers by theme: telling bots from humans in honeypot logs, LLM-agent honeypots, reverse Turing tests, defensive uses of prompt injection, and the older intrusion-detection work that the NSL-KDD baseline comes from. For each paper, say in a sentence or two what they did and what they found, then say how my work is similar or different.)

## 12. Experimental methods

The lab is two virtual machines on a host-only network: an Ubuntu victim and a Kali attacker. The victim records each SSH session as it happens. Every session is labelled by the account it logged in with, so the label never depends on anything the model later reads. This matters because it means the class cannot leak into a feature.

There are three classes: human, script, and ai_agent. From each session I build a set of features that describe how it behaves: the timing and gaps between commands, the typing rhythm when the session is interactive, how the session reacts to planted bait, and the overall shape of the session. Some of these are easy for a script to fake and some are not, and I kept that difference in mind when choosing them.

I compared four standard classifiers: a decision tree, Gaussian Naive Bayes, k-nearest neighbours, and a random forest. I used leave-one-group-out cross-validation, where all the sessions from one source are held out together, so no session ever helps score its own group. The exact parameters for each model are in `docs/operator-results.md`. The operator study described here is the main study for the course. The NSL-KDD comparison is a short baseline section, and the earlier log-window detection work is described as background.

## 13. Results

The deployed model is Gaussian Naive Bayes. It reaches a macro F1 of 0.952 (95% confidence interval 0.913 to 0.982), an accuracy of 0.933, and a ROC-AUC of 0.968. Per class, the F1 scores are 1.000 for human, 0.936 for script, and 0.921 for ai_agent. The random forest scores almost the same, and the confidence intervals overlap, so the honest conclusion is that the tree and simple models tie and I ship the simplest one.

To check whether the model only works on data like its training set, I held out whole AI frameworks and tested on public datasets it never saw. An AI framework it never trained on was still called automation in most of its sessions, and two external datasets of real human commands were called human most of the time. The exact numbers are in `docs/numbers-pack.md`.

The safety result is the one I care about most. In the replay of the live policy, none of the nine real typed human sessions were blocked. The policy needs two separate signals to agree before it blocks, and anything that might be a person goes to a human for review instead. I also compared Skynet to fail2ban on the same attacks: fail2ban stops the fast password-guessing burst but is blind to a bot or agent that logs in with the right password, and Skynet catches those by how they behave. (Put the tables and the figures from `docs/operator-results.md` and `docs/benchmark.md` here.)

## 14. Comparison with the literature (discussion)

(Compare the numbers above to the reviewed papers using the table in `docs/literature-sources.md`.) The most accurate model on my data is a tie between the simple and tree models, which is worth saying plainly rather than claiming one clear winner. The held-out tests are the honest part: they show the model is not only memorising its own data, but they also show where it gets weaker, which is on attackers and typists very different from the ones I collected. The main limits are the small dataset, the two AI frameworks, and a person who pastes every command, who can look like automation.

## 15. General evaluation and conclusion

The answer to the research question is a qualified yes. On lab data, a simple model can tell the three classes apart well enough to block automation, and the live policy is built so that a real person is never blocked on the model's say-so alone. The main weakness is that the dataset is small and collected by me, so the numbers would move with more data and more varied attackers. The clearest next step is to feed the analyst's review decisions back as new training labels, so the system keeps learning while it runs. In plain terms: Skynet is a small, honest proof that you can ask "who is really typing" and act on the answer without punishing the people you are trying to protect.

## 16. References

(Build this from the verified entries in `docs/literature-sources.md`, in the citation style the course asks for.)
