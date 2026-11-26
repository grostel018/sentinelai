# Improvement research — 2026-11-26

Notes kept aside for later. Nothing here is decided. Sources are checked at search level only
(abstracts, docs, articles); verify numbers in the originals before citing them in the report.

## 1. Honest state of SentinelAI's AI (from the code and docs/ai-impact.md)

- The AI already blocks on its own (ADR-003): Random Forest P(attack) >= 0.875 -> 120 s block.
- Weak points a jury will see:
  - the AI only adds value for slow SSH guessing; the rules catch everything else;
  - the "100% blocked" result is measured on our own synthetic generator (circular);
  - 287 / 1000 normal users go to human review (too much load);
  - live ML may still be off on the victim VM (no sklearn there; project-guide open item 3).
- Coverage today: SSH brute force, SSH user enumeration, web recon (404 bursts), recon->brute-force correlation.

## 2. Idea list (50), short form

Effort: S ~1 session, M 2-3, L a week+.

**A. More attack types**
1. ML web-attack classifier on nginx requests (SQLi, XSS, traversal, cmd injection) — M
2. Directory busting + web-login brute force — S
3. Port-scan detection from nftables logs (slow nmap) — M
4. HTTP flood / slowloris — S-M
5. Suspicious successful login (after failures, odd hour, new IP for user) — S
6. Post-login activity via auditd (reverse shell, sudo abuse, persistence) — M-L
7. More services (FTP, MySQL) — S each

**B. Smarter AI**
8. Multi-class attack type + modern dataset (CIC-IDS2017 / UNSW-NB15) — M
9. Leave-one-attack-out "unseen attack" test; autoencoder vs Isolation Forest — M
10. Per-IP sequence model (DeepLog / LSTM) — M-L
11. Attack-story correlation across stages (ATT&CK chain) — M
12. LLM zero-shot labelling of unknown log lines (conflicts with ADR-003; log injection risk) — M

**C. Learn over time**
13. Analyst feedback loop / active learning from the review queue — M
14. Drift detection + replay-buffer retraining (SSF style) — M
15. Online learning (river) vs batch — M

**D. Response and rigor**
16. Graduated response (repeat offenders, rate-limit vs block; RL as heavy version) — S-M / L
17. Honeypots / honeytokens as free certain labels — S
18. Red-team the AI (evasion: slower, rotating IPs, mimic timing) — M
19. SHAP explanations — S
20. Real benign traffic + public datasets instead of only our generator — M

**E. More attack types (2)**
21. DNS tunneling / exfiltration (entropy features) — M
22. Outbound C2 beaconing / reverse shell (periodicity) — M
23. Webshell / malicious upload detection — M
24. Distributed attacks via clustering (botnet, 1-2 tries per IP) — M
25. Password spraying — S
26. Bad bots / scrapers — S-M
27. File integrity + persistence watch — S-M
28. Cryptominer / resource abuse — M

**F. Better ML method**
29. XGBoost/LightGBM + Optuna + stratified CV — S
30. Learned fusion (stacking) of rules + ML scores — M
31. Conformal prediction for block vs review (error guarantee) — M
32. Cost-sensitive threshold — S
33. Self-supervised contrastive pretraining, few labels — M-L
34. SMOTE vs CTGAN/diffusion augmentation study — M
35. Feature selection study — S
36. Deep learning baseline (MLP / 1D-CNN / LSTM) — M
37. Probability calibration study (reliability, Brier) — S
38. Cross-dataset generalization — M
39. Lightweight / distilled model + latency — M

**G. LLM upgrades**
40. RAG over MITRE ATT&CK for explanations — M
41. Auto incident report + human rating — S
42. Prompt-injection hardening of the LLM layer — S-M
43. Natural-language queries over incidents (read-only text-to-SQL) — M
44. Local vs cloud LLM comparison — S-M
45. LLM drafts new Sigma rules, human approves — M

**H. Evaluation and system**
46. Head-to-head vs fail2ban / ModSecurity CRS / CrowdSec — M
47. Repeatable ATT&CK-mapped attack library -> real labelled lab dataset — M
48. Seeds, confidence intervals, McNemar test — S
49. Throughput / time-to-block under load — S
50. Federated learning across 2-3 victims — L

## 3. How the market does it (Linux servers)

- **Edge blockers:** fail2ban (rules), CrowdSec (YAML scenarios + community blocklist + bouncers). SentinelAI sits here today.
- **HIDS:** OSSEC / Wazuh — log analysis, file integrity, rootkit checks, vuln scan; mostly rules.
- **Kernel runtime / EDR:** Falco (syscall rules via eBPF); CrowdStrike, SentinelOne, Defender for Endpoint all use eBPF sensors on Linux. AI = static ML on files, behavioural AI on process trees (SentinelOne Storyline on-agent; CrowdStrike cloud Threat Graph).
- **SIEM / UEBA:** per-host and per-user baselining; Elastic ships Linux ML jobs ("rare process for this host / fleet"), anomaly score 0-100 -> alert.
- **AI SOC agents:** Microsoft Security Copilot triage agent is GA (phishing, now identity and cloud alerts, explains every verdict). Survey: 57% of teams review every AI verdict; 30% auto-execute even low-risk actions.
- **Pattern:** AI rarely blocks on anomaly alone; rules + ML layered; data scale (crowd) is the real advantage; events grouped into one story; LLMs triage and explain; beware "ML-washing".
- **SentinelAI's design (ADR-003) matches this practice** — useful for the defense.

## 4. What practitioners say (HN, forums, threat reports)

- Key-only SSH makes brute force irrelevant; failed logins are "noise". Alert on **successful** logins and logins from new IPs instead (Ask HN threads).
- fail2ban called "security theater" on key-only servers; risk of locking yourself out.
- If analysts don't trust AI decisions it is "an expensive tool that slows them down"; untailored AI adds new noise.
- Autonomous response is attack surface: an attacker can make the defender block legitimate targets (HN; IEEE CS; TrustedSec "the defensive stack is exposed").
- Same models on both sides; defenders at an asymmetric disadvantage (HN).
- **AI-agent attackers are now real:** Sysdig (May 2026) — first confirmed autonomous LLM-agent intrusion (Marimo RCE -> DB dump); LLMjacking at scale; Symantec "Skynet" agent. Palisade's LLM Agent Honeypot: 8.1 M attempts, few confirmed AI agents; agents answer in < ~1.5 s; prompt-injection traps reveal them. Research on deceiving attack agents: AgentTrap, "Hacking back the AI-hacker" (prompt injection as defense), "Say Shibboleth" (fingerprinting attack agents and their harnesses).
- Reddit could not be searched (it blocks the search crawler); no X/Mastodon threads were indexed.

## 5. Key sources

- Continual / active learning: https://arxiv.org/abs/2412.16264 · https://arxiv.org/html/2605.22324v1 · https://ceur-ws.org/Vol-3962/paper42.pdf
- Web attacks: https://www.nature.com/articles/s41598-023-48845-4 · https://peerj.com/articles/cs-2975/ · https://arxiv.org/html/2606.08649v1
- Zero-day: https://doi.org/10.3390/network6020023 · https://arxiv.org/html/2512.05069v1
- Conformal: https://arxiv.org/pdf/2609.19241 · https://www.alphaxiv.org/abs/2605.01962
- LLM honeypots: https://arxiv.org/html/2510.25939v4 · https://arxiv.org/abs/2410.13919 · https://arxiv.org/pdf/2610.02869 · https://arxiv.org/pdf/2410.20911 · https://arxiv.org/pdf/2611.12386
- Market: https://www.elastic.co/docs/reference/machine-learning/ootb-ml-jobs-siem · https://learn.microsoft.com/en-us/defender-xdr/phishing-triage-agent · https://www.vectra.ai/topics/agentic-soc · https://lumadock.com/tutorials/what-is-crowdsec · https://computingforgeeks.com/what-an-edr-agent-sees-on-linux-server/
- Practitioners: https://news.ycombinator.com/item?id=34077205 · https://news.ycombinator.com/item?id=47091469 · https://news.ycombinator.com/item?id=48300699 · https://news.ycombinator.com/item?id=47578086 · https://www.computer.org/publications/tech-news/trends/autonomous-security-attack-surface · https://trustedsec.com/blog/the-defensive-stack-is-exposed
- AI attackers: https://labs.cloudsecurityalliance.org/research/csa-research-note-llmjacking-offensive-ai-tooling-20260618-c/ · https://www.security.com/threat-intelligence/ai-llmjacking-skynet

## 6. Chosen direction (2026-11-26): "who's at the keyboard" + "can't be turned against you"

Classify the operator of each session (owner / script / human intruder / AI agent) — a reverse
Turing test — and pick a response that an attacker cannot exploit to get innocents blocked.

## 6b. Course concepts we can use (YZM 3217 slides, read 2026-11-26)

- **Lecture 1 (AI basics):** four kinds of AI (think/act, human/rational); Turing test set-up
  (interrogator, keyboard, the machine "programmed to lie"; Turing's own example has the program
  pause ~30 s before an arithmetic answer to seem human); ELIZA; Chinese Room; Eugene Goostman.
  -> Skynet is the interrogator; timing is the classic giveaway; an LLM agent obeying bait text it
  does not "understand" is a Chinese Room in action; a cheap ELIZA-style decoy vs an LLM decoy.
- **Agents:** PEAS, environment types, simple reflex -> model-based -> goal-based -> utility-based ->
  learning agent (performance element, learning element, critic, problem generator).
  -> today's rules = simple reflex agent (the mousetrap slide); per-session belief = model-based;
  block-vs-review by cost = utility-based; honeytoken/bait hits as the critic + retraining = learning agent.
  Environment: partially observable, stochastic, sequential, dynamic, multi-agent (adversarial).
- **Uninformed search (BFS/DFS/IDS, O(b^d)):** an attacker's exploration is a search; decoys and
  tarpits raise the attacker's branching factor and depth, i.e. its search cost.
- **Data mining:** KDD process, CRISP-DM (use as the report's methodology), classification (decision
  tree, Naive Bayes, KNN, ANN), clustering, deviation detection, association rules (command
  sequences), genetic algorithms, logs as big data (3V).

## 7. Second forum round (2026-11-26)

- **Sysadmins vs AI scrapers:** Anubis (proof-of-work, "CAPTCHA in reverse"), Nepenthes / Iocaine
  tarpits (endless fake pages; Iocaine poisons the scraper's data). HN reports crawlers learned to
  solve Anubis and use tens of thousands of IPs. https://lwn.net/Articles/1028558/ ·
  https://news.ycombinator.com/item?id=44914773 · https://news.ycombinator.com/item?id=46608840
- **SSH tarpit endlessh:** once held 1,378 scanners for ~20 h; a 2020 study says scanners never
  reach a login attempt; skeptics say scripts drop after seconds. https://nullprogram.com/blog/2019/03/22/ ·
  https://stratigery.com/posts/ssh-tarpit/
- **Reverse Turing test:** bots type uniformly / fast, humans irregularly; Palisade agents reply in
  ~1.7 s. https://arxiv.org/pdf/2410.13919 · https://www.eecis.udel.edu/~hnw/paper/comnet13.pdf
- **Honeytokens in practice:** decoy AWS key contained an incident in < 2 min vs 4 days without;
  Dragos canary prompts were stolen inside AI providers. https://www.dragos.com/blog/ai-supply-chain-security-canary-tokens
- **Prompt injection as defense:** Mantis plants hidden injections in decoy responses so an attacking
  LLM derails itself; OWASP notes Unicode tag characters (U+E0000-E007F) carry instructions invisible
  to humans. https://arxiv.org/pdf/2410.20911 · https://arxiv.org/pdf/2508.21669 ·
  https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html
- **Agent intrusions on HN (2026):** Hugging Face analysed 17,000+ events with LLM agents to rebuild
  the timeline; commercial models' guardrails refused forensic requests, so they used an open-weight
  model. An OpenAI monitor wrongly treated a failed lookup as proof the attempt failed.
  https://news.ycombinator.com/item?id=48997548 · https://news.ycombinator.com/item?id=49849985 ·
  https://news.ycombinator.com/item?id=49853137
- **Bayesian / game-theory defence:** defender keeps a belief over attacker type, updated by Bayes'
  rule; signaling games. https://ar5iv.labs.arxiv.org/html/1906.09687 · https://arxiv.org/pdf/2212.04281.pdf
- **Cowrie behaviour:** multi-minute command sessions suggest a human; attackers fingerprint honeypots
  (Cowrie accepts random passwords). https://isc.sans.edu/diary/More+Honeypot+Fingerprinting+Scans/32878 ·
  https://link.springer.com/article/10.1007/s10207-026-01221-5
