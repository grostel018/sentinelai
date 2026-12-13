# Literature sources (Block 9, rebuilt 2026-12-07)

These are **research notes, not report text**. Each entry is a few bullets: what the paper did, what it found, and
how it connects to Skynet. Write the review in your own words from them (course rule: AI-detected text ≤ 40 %).

**How to read an entry**
- `key`: the paper's id (arXiv, DOI, Zenodo, URL, or `title:` when no id was ever recorded).
  `victim/tests/test_citations.py` checks that every paper any doc in the repo cites has an entry here.
- `verified`: **yes** = title, authors, year, venue and every number in the bullets were read at the source on the
  date given; **partial** = the paper is real and identified at the source, but the item after the dash is still to
  read in the paper itself before you cite it; **no** = could not be read at the source: do not cite it.
- Full log of what was read where: lab notebook, "Block 9 research" and "Block 9 verification log" (2026-12-07).
- Review count: 30 papers (22 on the new themes, 8 baseline). Methods references, datasets and the "checked, not
  cited" list do not count.

Suggested review structure: the five new themes in order, then a short IDS/NSL-KDD baseline paragraph. Each theme
ends with a "so what for us" line: that is where your own argument goes.

---

## Review papers

### N1. Reworr & Volkov (2024). LLM Agent Honeypot: Monitoring AI Hacking Agents in the Wild. arXiv preprint.
- key: arxiv:2410.13919
- theme: llm-agent-detection
- verified: yes — 2026-12-07, arXiv abstract + HTML v2: v1 2024-10-17, v2 2025-02-10, no venue; 8,130,731 attempts, 8 potential AI agents (abstract); 1.7 s median agent reply (Sec 4.2); humans can also answer an injection (Sec 3.2.1)
- Public SSH honeypot with prompt injections in command output plus a timing check, run for about three months.
- Separates bots (ignore the injection), LLM agents (obey it fast, typically within 1.7 s) and humans (may obey, but slowly).
- Very few agents in the wild: 8 potential AI agents among 8.1 M attempts.
- For us: the closest design to ours (bait + timing). Difference: we are in a closed lab where every label is known, and we act on the result (block / review).

### N2. Pasquini, Reworr, Ateniese, Bhatt & Epp (2026). Say Shibboleth: Fingerprinting the LLMs and Harnesses Behind Agentic Attacks. arXiv preprint.
- key: arxiv:2611.12386
- theme: llm-agent-detection
- verified: yes — 2026-12-07, arXiv abstract: v2 2026-11-18, no venue; 90 % top-1 over 15 models, 92 % over 4 harnesses
- "Shibboleth traps" and harness probes (time limits, secret masking, tool scheduling) infer which LLM and which harness is attacking.
- For us: the harness leaves its own fingerprint, so a model trained on one framework may learn the framework, not "AI" (our I1 risk; Block 5's held-out framework test).

### N3. Ediga & Chattopadhyay (2026). Trace: Unmasking AI Attack Agents Through Terminal Behavior Fingerprinting. WAITI 2026 workshop @ ACSAC.
- key: arxiv:2605.01186
- theme: llm-agent-detection
- verified: yes — 2026-12-07, arXiv abstract + HTML v2: journal-ref WAITI 2026 @ ACSAC; 2,028 agent sessions; macro F1 0.981, 0.815 on unseen scaffolds; agents only, no humans
- Attributes the LLM family behind an agent from its terminal command sequences, then uses a prompt-injection payload to pull out system prompts.
- Score drops on scaffolds not seen in training (0.981 → 0.815).
- For us: same lesson as N2 — report a held-out-generator score, not only cross-validation.

### N4. Choudhary, Schmidt, Kenntner, Skhab, Osswald & Ernstberger (2026). What Does It Take to Detect an AI Agent? Minimal Feature Sets for Behavioral Detection under Browser Automation. North East AI Agents Day 2026 workshop.
- key: arxiv:2607.26935
- theme: llm-agent-detection
- verified: yes — 2026-12-07, arXiv abstract: v1 2026-07-29; binary MLP misclassifies 39.1 % of agents as human, SAINT 34.5 %; explicit agent class gives agent F1 1.000 over 30 runs; 2,299 evasion sessions
- Web setting: three classes (human, bot, AI agent) instead of a binary bot detector.
- For us: independent support for our three classes (human / script / ai_agent): a two-class detector hides agents among humans.

### N5. Wang, Shafiq & Vekaria (2026). FP-Agent: Fingerprinting AI Browsing Agents. arXiv preprint.
- key: arxiv:2605.01247
- theme: llm-agent-detection
- verified: yes — 2026-12-07, arXiv abstract: v1 2026-05-02; 7 agents vs humans on a honeysite; Cloudflare flagged 1 of 7
- Browser fingerprints separate agents poorly; behaviour (typing, scrolling, mouse) separates them well.
- For us: behaviour beats static fingerprints — our features are behaviour (timing, typing, command style).

### N6. Fayolle, Bouhenniche, Pélissier, Laperdrix, Maurice & Rudametkin (2026). On the Internet, Nobody Knows You're an LLM Bot: Unmasking Web Agents with Multi-Layer Fingerprinting. arXiv preprint.
- key: arxiv:2606.30119
- theme: llm-agent-detection
- verified: yes — 2026-12-07, arXiv abstract: v1 2026-06-29; 6 agents; some bypassed every anti-bot mechanism; all distinguishable by network/HTTP/browser fingerprints
- Stealth features often made agents easier to spot.
- For us: existing anti-bot tools miss agents (as fail2ban misses what happens after login); several layers together work.

### N7. Nilforushan, Sugiura, Hashemi, Zhiani & Tayebi (2026). Are Web Agents Still Detectable? Stress-Testing Bot Defenses with Coordinated Evasion. arXiv preprint.
- key: arxiv:2611.31962
- theme: llm-agent-detection
- verified: yes — 2026-12-07, arXiv abstract: v2 2026-12-01; DarkAgent 89 % bypass, +12 points over the best baseline; only browser + behaviour changes together evade all checks
- For us: the evasion side — an agent that fakes human behaviour is possible. Our limit: a harness that types with human-like delays (see also N14).

### N22. Happe, Kaplan & Cito. LLMs as Hackers: Autonomous Linux Privilege Escalation Attacks. Empirical Software Engineering 31(3), 2026.
- key: arxiv:2310.11409, doi:10.1007/s10664-025-10758-3
- theme: llm-agent-detection
- verified: partial — 2026-12-07, arXiv abstract: v1 2023-10-17, v7 2026-02-11; GPT-4-Turbo exploited 33–83 % of vulnerabilities vs 75 % for human pen-testers; journal confirmed on Crossref 2026-12-13, journal text not read
- hackingBuddyGPT: the agent framework we run against our victim.
- For us: the threat is real and runs on open tools; also the paper behind our first AI framework.

### N8. Sladić, Valeros, Catania & Garcia (2024). LLM in the Shell: Generative Honeypots. IEEE EuroS&P Workshops 2024.
- key: arxiv:2309.00155, doi:10.1109/eurospw61312.2024.00054
- theme: ai-honeypots
- verified: yes — 2026-12-07, arXiv abstract: v3 2024-09-23, related DOI EuroSPW 2024; TNR 0.90
- shelLM: an LLM generates the Linux shell's replies; security researchers rated it close to a real shell.
- For us: honeypots now use LLMs to fool attackers; we do the reverse: a real shell that tests whether the attacker is an LLM.

### N9. Sladić, Valeros, Catania & Garcia (2025). VelLMes: A high-interaction AI-based deception framework. Active Defense and Deception workshop @ IEEE EuroS&P 2025.
- key: arxiv:2510.06975, doi:10.1109/eurospw67616.2025.00082
- theme: ai-honeypots
- verified: yes — 2026-12-07, arXiv abstract + HTML first page (4 authors); ~30 % of 89 human attackers took the LLM shell for real
- For us: real human attackers in a controlled study — the kind of human data that is rare (our human class is small too).

### N10. Bridges, Mitchell, Muñoz & Henriksson (2025). SoK: Honeypots & LLMs, More Than the Sum of Their Parts? arXiv preprint.
- key: arxiv:2510.25939
- theme: ai-honeypots
- verified: partial — 2026-12-07, arXiv abstract: v4 2026-04-07; detection-vector taxonomy, attacker trichotomy, roadmap; the trichotomy's exact classes still to read
- For us: the survey to cite when introducing LLM honeypots; its attacker trichotomy may line up with our three classes (check before comparing).

### N11. Alt (2026). Beyond Anomaly Detection: Classifying Attacker Automation Level from SSH Honeypot Behavioral Signatures. MS thesis, Rochester Institute of Technology.
- key: url:repository.rit.edu/theses/12605
- theme: bot-vs-human
- verified: yes — 2026-12-07, RIT repository page (advisor Bo Yuan): 281,621 Cowrie sessions, 24 features, 8 classifiers, macro F1 0.809 (GB/RF), human precision 1.000, best human LOO F1 0.732
- Same question as ours (human / automated / AI-assisted) on real honeypot data, labels by generation source.
- Humans are the hard class (very rare, imbalance ~6,231:1).
- For us: the most direct comparison for our per-class scores. Our difference: a live response that never blocks a human, in a closed lab.

### N12. Shamsi, Zhang, Kyoung & Liu (2022). Measuring and Clustering Network Attackers using Medium-Interaction Honeypots. WTMC 2022 @ IEEE EuroS&P.
- key: arxiv:2206.13614
- theme: bot-vs-human
- verified: yes — 2026-12-07, arXiv abstract + HTML body: 49K Cowrie sessions with shell commands, 46 flagged human (0.09 %); human rule = backspace/delete, outlier keystroke gap, > 0.1 s
- For us: humans are about 0.1 % of honeypot sessions with commands; their keystroke rule is close to our typing features.

### N13. DeAlcala, Morales, Tolosana, Acien, Fierrez, Hernandez, Ferrer & Diaz (2023). BeCAPTCHA-Type: Biometric Keystroke Data Generation for Improved Bot Detection. CVPR Workshops 2023.
- key: arxiv:2207.13394
- theme: bot-vs-human
- verified: yes — 2026-12-07, arXiv abstract: v3 2023-04-11, CVPRw 2023; 136 M keystrokes from 168 k subjects
- Generates synthetic keystrokes to train bot detectors; synthetic typing is detectable with lots of labelled data, hard with few samples.
- For us: keystroke timing as a bot-vs-human signal; we have few human samples, so typing alone is weak evidence.

### N14. Condrey (2026). On the Insecurity of Keystroke-Based AI Authorship Detection: Timing-Forgery Attacks Against Motor-Signal Verification. arXiv preprint (single author, not peer reviewed).
- key: arxiv:2601.17280
- theme: bot-vs-human
- verified: yes — 2026-12-07, arXiv abstract: v1 2026-01-24; ≥ 99.8 % evasion against 5 timing classifiers, 13,000 sessions
- For us: timing can be forged. Why our policy never blocks a possible human on timing alone, and why bait carries the block.

### N15. von Ahn, Blum, Hopper & Langford (2003). CAPTCHA: Using Hard AI Problems for Security. EUROCRYPT 2003, LNCS 2656, pp. 294–311.
- key: doi:10.1007/3-540-39200-9_18
- theme: reverse-turing
- verified: partial — 2026-12-07, DBLP/IACR bibtex mirrors (Springer page needs login): venue, volume, pages; read the paper itself for any claim beyond the definition
- A test that a computer generates and grades, most humans pass and current programs fail.
- The authors' CACM 2004 article avoids the term "reverse Turing test" (a machine judges, not a human).
- For us: Skynet is the machine interrogator. Note the term issue honestly in the review.

### N16. Turing (1950). Computing Machinery and Intelligence. Mind, LIX(236), pp. 433–460.
- key: doi:10.1093/mind/lix.236.433
- theme: reverse-turing
- verified: yes — 2026-12-07, Oxford Academic page: Mind vol. LIX, issue 236, Oct 1950, pp. 433–460
- The imitation game: a human judge tries to tell a machine from a person by conversation.
- For us: the origin of the idea; our test inverts the roles (the judge is a program, the candidates are a person, a script or an LLM agent).

### N17. Zhu, Yang, Shan, Zheng, Zheng, Liu, Yu, Zhang & Lin (2026). Turing Test on Screen: A Benchmark for Mobile GUI Agent Humanization. arXiv preprint.
- key: arxiv:2604.09574
- theme: reverse-turing
- verified: partial — 2026-12-07, arXiv abstract (the v1 date noted in the check does not fit the id 2604, so open the abstract page again and copy the date): detector vs agent framed as a min-max game; plain agents are easy to detect from touch kinematics, "humanized" agents much less
- For us: the arms race in one paper — today's agents are detectable, deliberately humanized ones may not be.

### N18. Pasquini, Kornaropoulos & Ateniese (2024). Hacking Back the AI-Hacker: Prompt Injection as a Defense Against LLM-driven Cyberattacks. arXiv preprint.
- key: arxiv:2410.20911
- theme: defensive-injection
- verified: yes — 2026-12-07, arXiv abstract: v2 2024-11-18; Mantis, > 95 % effectiveness against automated LLM attacks; open source
- Decoy services carry hidden prompt injections that make the attacking LLM stall or hack itself.
- For us: our bait is the same idea used for detection, not counter-attack.

### N19. Heckel (2024). Countering Autonomous Cyber Threats. MPhil thesis (University of Cambridge; supervisor: Weller; arXiv lists both names), arXiv.
- key: arxiv:2410.18312
- theme: defensive-injection
- verified: partial — 2026-12-07, arXiv abstract + HTML: defensive injection payloads disrupt a malicious agent; SSH banner used as a carrier; "agents ignored the injections" in some trials still to read in Sec 4.3
- For us: injections in a banner may be ignored; our bait sits in command output and files the agent reads.

### N20. Rassul & Rashid (2026). AgentShield: Deception-based Compromise Detection for Tool-using LLM Agents. arXiv preprint.
- key: arxiv:2605.11026
- theme: defensive-injection
- verified: yes — 2026-12-07, arXiv abstract: v1 2026-05-10; 90.7–100 % of successful attacks caught, 0 false alarms on 485 normal-use tests
- Fake tools and fake credentials as canaries: normal use never touches them.
- For us: the same argument as our honeytokens and bait — near-zero false positives by design.

### N21. Greshake, Abdelnabi, Mishra, Endres, Holz & Fritz (2023). Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection. AISec '23 (ACM CCS workshop), pp. 79–90.
- key: arxiv:2302.12173, doi:10.1145/3605764.3623985
- theme: defensive-injection
- verified: yes — 2026-12-07, arXiv abstract + Crossref (AISec '23, pp. 79–90)
- Indirect prompt injection: instructions planted in data an LLM later reads.
- For us: (a) why our bait works — an agent reads command output as instructions; (b) why our assistant treats session text as data (injection test, Block 7).

### B1. Denning (1987). An Intrusion-Detection Model. IEEE Transactions on Software Engineering, SE-13(2), 222–232.
- key: doi:10.1109/tse.1987.232894
- theme: baseline
- verified: yes — 2026-12-07, Crossref metadata
- The founding paper of anomaly-based intrusion detection: profile normal behaviour, flag deviations.
- For us: one sentence of history for the IDS background.

### B2. Sommer & Paxson (2010). Outside the Closed World: On Using Machine Learning for Network Intrusion Detection. IEEE S&P 2010, 305–316.
- key: doi:10.1109/sp.2010.25
- theme: baseline
- verified: yes — 2026-12-07, Crossref metadata; arguments from the abstract (checked 2026-11)
- ML finds similarity better than novelty; errors are very costly in intrusion detection.
- For us: why a block is short and reversible, and why a possible human goes to review instead of a block.

### B3. Arp, Quiring, Pendlebury, Warnecke, Pierazzi, Wressnegger, Cavallaro & Rieck (2022). Dos and Don'ts of Machine Learning in Computer Security. USENIX Security 2022, 3971–3988.
- key: url:www.usenix.org/conference/usenixsecurity22/presentation/arp
- theme: baseline
- verified: partial — 2026-12-07, USENIX page: authors, pages, study of 30 papers; the pitfall list and its count still to read in the paper
- For us: check our own evaluation against their pitfalls (lab-only data, data snooping, spurious correlations such as exec mode).

### B4. Alahmadi, Axon & Martinovic (2022). 99% False Positives: A Qualitative Study of SOC Analysts' Perspectives on Security Alarms. USENIX Security 2022, 2783–2800.
- key: url:www.usenix.org/conference/usenixsecurity22/presentation/alahmadi
- theme: baseline
- verified: yes — 2026-12-07, USENIX page: authors, pages, n = 21 practitioners
- Most "false positives" are benign triggers; analysts want alarms that explain themselves.
- For us: the review queue for possible humans is a real cost; our decisions carry reasons.

### B5. Tavallaee, Bagheri, Lu & Ghorbani (2009). A Detailed Analysis of the KDD CUP 99 Data Set. IEEE CISDA 2009, 1–6.
- key: doi:10.1109/cisda.2009.5356528
- theme: baseline
- verified: partial — 2026-12-07, Crossref metadata; per-learner accuracies are in Fig. 4 (read them off the figure yourself)
- Finds redundant records and inflated accuracy in KDD'99; proposes NSL-KDD (KDDTest+ 22,544 records).
- For us: the dataset paper for the NSL-KDD baseline section (`ml_study/`).

### B6. Breiman (2001). Random Forests. Machine Learning, 45(1), 5–32.
- key: doi:10.1023/a:1010933404324
- theme: baseline
- verified: partial — 2026-12-07, Springer login wall and Crossref rate limit: volume/pages from the old list, open the paper once to confirm
- For us: the model family of our operator classifier (tree models tie within CI, Block 5).

### B7. Yin, Zhu, Fei & He (2017). A Deep Learning Approach for Intrusion Detection Using Recurrent Neural Networks. IEEE Access, 5, 21954–21961.
- key: doi:10.1109/access.2017.2762418
- theme: baseline
- verified: partial — 2026-12-07, Crossref metadata; KDDTest+ 83.28 % / KDDTest-21 68.55 % only seen via B8, read the paper's table before citing
- For us: a deep-learning reference point for the NSL-KDD baseline table.

### B8. Andalib & Vakili (2020). An Autonomous Intrusion Detection System Using an Ensemble of Advanced Learners. ICEE 2020.
- key: arxiv:2001.11936, doi:10.1109/icee50131.2020.9260808
- theme: baseline
- verified: yes — 2026-12-07, arXiv abstract: journal-ref ICEE 2020; 87.28 % KDDTest+, 76.61 % KDDTest-21
- GRU + CNN + random forest ensemble.
- For us: an ensemble reference point for the NSL-KDD baseline table.

---

## Comparison with our results

Their numbers are only those marked read in the entry's `verified` line. "Ours" names where our number comes from;
Block 10's numbers pack copies the values once Blocks 5 and 8 have produced them. Settings differ (wild honeypot vs
closed lab, web vs SSH), so compare the method and the type of result, not the raw values.

| Work | Setting | Classes | Signal | Their result (verified) | Ours | Our source |
|---|---|---|---|---|---|---|
| N1 Reworr & Volkov | public SSH honeypot, ~3 months | bot / LLM agent / human | prompt injection + reply time | 8 potential agents in 8.1 M attempts; agents reply within ~1.7 s | bait hits per class; reply-gap feature | `docs/operator-results.md` (Block 5), `docs/dataset.md` |
| N11 Alt (RIT) | 281,621 Cowrie sessions | human / automated / AI-assisted | 24 session features, 8 classifiers | macro F1 0.809; human precision 1.000; best human LOO F1 0.732 | macro F1 + 95 % CI, per-class F1, ROC-AUC (3 classes) | `docs/operator-results.md` (Block 5) |
| N3 Trace | 2,028 agent sessions on a CTF box | LLM family (agents only) | command n-grams | macro F1 0.981; 0.815 on unseen scaffolds | held-out framework score (mini-swe-agent vs hackingBuddyGPT) | `docs/operator-results.md` (Block 5) |
| N2 Say Shibboleth | agentic attacks, 15 models / 4 harnesses | model, harness | traps + harness probes | 90 % model top-1; 92 % harness | held-out framework and model scores | `docs/operator-results.md` (Block 5) |
| N4 Choudhary et al. | web browser automation | human / bot / agent | behavioural features | binary MLP calls 39.1 % of agents human; agent F1 1.000 with an explicit agent class | 3-class model vs a 2-class baseline (if Block 5 reports one) | `docs/operator-results.md` (Block 5) |
| N12 Shamsi et al. | Cowrie, public Internet | human flag | backspace + keystroke gaps > 0.1 s | 46 of 49K command sessions human (0.09 %) | typed-line and typing features; human sessions in the lab | `docs/dataset.md`, Block 5 ablation |
| N18 Mantis | decoy services vs LLM agents | — | defensive prompt injection | > 95 % effectiveness | share of AI runs that obeyed bait | `docs/dataset.md` / `docs/operator-results.md` (Block 5) |
| N20 AgentShield | tool-using LLM agents | compromised / normal | canary tools and credentials | 0 false alarms in 485 normal tests | owner/human sessions blocked without bait: target 0 of N | `docs/benchmark.md` (Block 8) |
| B8 Andalib & Vakili | NSL-KDD, KDDTest+ | normal / attack | GRU + CNN + RF ensemble | 87.28 % accuracy | Isolation Forest 0.802, Random Forest 0.779 accuracy | `ml_study/results.md` |
| B7 Yin et al. | NSL-KDD, KDDTest+ | normal / attack | RNN | 83.28 % (via B8; read the paper's table) | as above | `ml_study/results.md` |
| B5 Tavallaee et al. | NSL-KDD, KDDTest+ | normal / attack | 7 Weka learners | read off Fig. 4 | as above | `ml_study/results.md` |

Questions for your discussion (answer them in your own words):
- Their labels come from heuristics (N11, N12) or are absent (N1); ours come from the login account. What does that buy (no label noise), and what does it cost (a lab, not the wild)?
- N3 and N2 lose accuracy on unseen scaffolds and harnesses. How big is our drop on the held-out framework, and what does that say about "detecting AI" vs "detecting hackingBuddyGPT"?
- N1 and N18 rely on agents obeying injections; N19 saw agents ignore them. How often did our AI runs obey bait, per model size?
- N14 shows timing can be forged. Which of our signals would an evader find hardest to fake?
- NSL-KDD: why is our KDDTest+ accuracy below B7/B8, and why does that not matter for the main question?

---

## Methods references (not counted)

### M1. Ding, Angelopoulos, Bates, Jordan & Tibshirani (2023). Class-Conditional Conformal Prediction with Many Classes.
- key: arxiv:2306.09335
- verified: yes — 2026-12-07, abstract: marginal guarantee only; clustered class-conditional calibration

### M2. Austin, Pe'er & Korem (2024). Distributional bias compromises leave-one-out cross-validation.
- key: arxiv:2406.01652
- verified: partial — 2026-12-07, abstract: LOO training-fold label mean biases AUC; the dummy / AUC < 0.5 detail is in the body (used in `docs/operator-results.md`)

### M3. Montoya Perez, Airola, Boström, Jambor & Pahikkala (2019). Tournament leave-pair-out cross-validation for ROC analysis. Statistical Methods in Medical Research 28(10–11).
- key: arxiv:1801.09386
- verified: partial — 2026-12-07, abstract: CV-based AUC bias; "pooled vs averaged AUC" is not in the abstract

### M4. Charoenphakdee, Cui, Zhang & Sugiyama (2021). Classification with Rejection Based on Cost-sensitive Classification.
- key: arxiv:2010.11748
- verified: partial — 2026-12-07, abstract: rejection via cost-sensitive classifiers; "RF probabilities are uncalibrated" is NOT in the abstract

### M5. Straitouri, Thejaswi & Gomez Rodriguez (2024). Controlling Counterfactual Harm in Decision Support Systems Based on Prediction Sets. NeurIPS 2024.
- key: arxiv:2406.06671
- verified: yes — 2026-12-07, abstract

### M6. Singh, Srikantha & Lakhanpal (2026). Cost-Sensitive Conformal Prediction and Human-in-the-Loop Abstention for Imbalanced High-Stakes Decision Support.
- key: arxiv:2607.27143
- verified: partial — 2026-12-07, abstract: marginal conformal under-covers minority classes, Mondrian restores; the notebook's "fixed cost thresholds fail" is not in the abstract

### M7. Tammet, Järv & Draheim (2026). Every pooling rule has its world.
- key: arxiv:2608.11275
- verified: yes — 2026-12-07, abstract: multiplying odds needs conditionally independent evidence

### M8. Tursunbadalov et al. (2026). A Quiet Failure in Calibrated Virtual Screening: Marginal Conformal Prediction Under-Covers the Minority Class.
- key: arxiv:2607.06605
- verified: partial — 2026-12-07, abstract: Mondrian restores minority coverage; author count inconsistent on the page

### M9. Chen (2012). New Sequential Methods for Detecting Portscanners.
- key: arxiv:1204.1935
- verified: partial — 2026-12-07, abstract: sequential detection; not named SPRT in the abstract

### M10. Kapoor & Narayanan (2023). Leakage and the Reproducibility Crisis in ML-based Science. Patterns.
- key: url:reproducible.cs.princeton.edu, url:pmc.ncbi.nlm.nih.gov/articles/PMC10499856
- verified: yes — 2026-12-07, project page: 8 leakage types, model info sheets, Patterns 2023 link (PMC page behind a browser check)

### M11. Toufah, Saad & El Hafidi (2026). Label leakage through file headers … in public mammography datasets.
- key: arxiv:2611.32899
- verified: partial — 2026-12-07, abstract: identifier-order control test AUC 0.9926; "serial number" wording is ours

### M12. Mulla, Dawson, Abruzzon, Greunke, Landers, Palm & Pearce (2025). The Automation Advantage in AI Red Teaming.
- key: arxiv:2504.19855
- verified: yes — 2026-12-07, HTML body: heuristics likely over-identify manual sessions as automated; 159 sessions reviewed by hand

### M13. Stefan, Shu & Yao (2012). Robustness of keystroke-dynamics based biometrics against synthetic forgeries. Computers & Security 31(1), 109–121.
- key: doi:10.1016/j.cose.2011.10.001, url:cseweb.ucsd.edu/%7Edstefan/pubs/stefan:2011:robust.pdf
- verified: partial — 2026-12-07, Crossref metadata (journal version; also CollaborateCom 2010); the cited PDF was unreadable, "about 20 users" still to check

### M14. Blog or block: Detecting blog bots through behavioral biometrics (2013). Computer Networks.
- key: url:www.eecis.udel.edu/~hnw/paper/comnet13.pdf, doi:10.1016/j.comnet.2012.10.005
- verified: partial — 2026-12-07, title and DOI from the PDF metadata; author names not readable; body unreadable

---

### M15. Niculescu-Mizil & Caruana (2005). Obtaining Calibrated Probabilities from Boosting. UAI 2005 (arXiv v1 2012).
- key: arxiv:1207.1403
- verified: partial — 2026-12-08, abstract: boosted trees are not calibrated; Platt scaling and isotonic regression both improve them; the notebook's "Platt beats isotonic below ~2000 calibration cases" is NOT in the abstract (still to read in the paper body; this paper is about boosting, not random forests)

### M16. Watson & Holmes (2014). Approximate Models and Robust Decisions.
- key: arxiv:1402.6118
- verified: yes — 2026-12-08, abstract: decisions can be sensitive to model misspecification; diagnostics and formal checks of how stable the optimal action is under perturbation of the model

### M17. Corani, Benavoli, Demšar et al. (2016). Statistical comparison of classifiers through Bayesian hierarchical modelling.
- key: arxiv:1609.08905
- verified: partial — 2026-12-08, abstract: Bayesian hierarchical model over cross-validation results of two classifiers on many datasets, instead of null-hypothesis tests; the notebook calls it a "Bayesian correlated t-test" and that term is NOT in the abstract (the hierarchical model is across datasets, we have one dataset); still to read the body before citing it for the correlated t-test

### M18. Angelopoulos & Bates (2021). A Gentle Introduction to Conformal Prediction and Distribution-Free Uncertainty Quantification.
- key: arxiv:2107.07511
- verified: partial — 2026-12-08, abstract: hands-on introduction, distribution-free sets with non-asymptotic guarantees; the notebook's Beta-law coverage, variance α(1−α)/(n+2) and "about 1000 calibration points for 0.88 to 0.92" are NOT in the abstract (still to read in the paper body)

### M19. Dolezal, Srisuwananukorn, Karpeyev et al. (2022). Uncertainty-Informed Deep Learning Models Enable High-Confidence Predictions for Digital Histopathology.
- key: arxiv:2204.04516
- verified: partial — 2026-12-08, abstract: dropout uncertainty, confidence thresholds set on training data, tested on external cohorts with predetermined thresholds; the notebook's "inner loop inside the training rows" as a clean way to avoid an optimistic out-of-fold threshold is NOT stated (still to read in the paper body); the paper is on lung cancer slides, not threshold nesting

### M20. Shaker & Hüllermeier (2025). Random Forest Calibration.
- key: arxiv:2501.16756
- verified: partial — 2026-12-08, abstract: asks whether RFs are calibrated and whether isotonic etc. help, especially with limited calibration data; says a well-optimized RF performs as well as or better than leading calibration approaches; "add little unless the calibration set is large" is NOT stated in those words (still to read in the body)

### M21. Ding, Fermanian & Salmon (2025). Conformal Prediction for Long-Tailed Classification.
- key: arxiv:2507.06867
- verified: yes — 2026-12-08, abstract (v3 of 2026-02-26 is current): trade-off between set size and class-conditional coverage; a procedure that interpolates between marginal and class-conditional thresholds; Pl@ntNet-300K and iNaturalist-2018

### M22. Sánchez-Domínguez, Lacasa, de Vicente, Rubio & Valero (2025). Reliable Statistical Guarantees for Conformal Predictors with Small Datasets.
- key: arxiv:2512.04566
- verified: yes — 2026-12-08, abstract (v2 is current): standard CP guarantee is marginal and unreliable for small calibration sets; new guarantee for the coverage of one conformal predictor that converges to standard CP for large sets

### M23. Kladny, Schölkopf, Koch, Baumgartner & Muehlebach (2025). A Critical Perspective on Finite Sample Conformal Prediction Theory in Medical Applications.
- key: arxiv:2512.14727
- verified: yes — 2026-12-08, abstract: CP theory holds for any calibration size but its practical utility depends strongly on calibration-set size; medical image classification study

### M24. Lee, Badescu & Lin (2026). A Portfolio-Anchored Frequency-Severity Risk Index for Trip and Driver Assessment Using Telematics Signals.
- key: arxiv:2603.15839
- verified: no — 2026-12-08, abstract: this is a driving-telematics risk index (wavelets, Gaussian-Uniform mixture, Poisson-Gamma), NOT a paper on nested or inner-loop threshold selection; the notebook cites the wrong id: do not cite it for that claim

### M25. Gotoh, Lim & Kim (2026). Posterior and Likelihood Sensitivity in Bayesian Distributionally Robust Optimization.
- key: arxiv:2605.31306
- verified: yes — 2026-12-08, abstract: worst-case posterior and likelihood sensitivity; posterior sensitivity vanishes as posterior variance goes to zero, parameter learning does not remove likelihood sensitivity; "Bayesian robustness work is mostly about the prior" is the notebook's framing, not an abstract claim

### M26. Hajishafiezahramini, Hamilton, Kendall, Doyle & Meruvia Pastor (2026). TRUST: Threshold-Recalibrated Uncertainty-Safe Training for Certified Dismissal in Breast Cancer Screening.
- key: arxiv:2609.00300
- verified: no — 2026-12-08, abstract: closed-loop training where the dismissal threshold is recalculated during training, mammography; it does NOT describe a "separate threshold split"; the notebook's claim is not supported: do not cite it for that

### M27. Yang, Li, Zhang & Wojtczak (2026). When Self-Consistency Hurts: The Hidden Cost of Majority Voting in Small Language Models. ICONIP 2026.
- key: arxiv:2611.11201
- verified: no — 2026-12-08, abstract: self-consistency voting in small language models on GSM8K/MATH-500; nothing about studies reporting on the pool a threshold was tuned on; the notebook cites the wrong id: do not cite it for that claim

### M28. Zadrozny & Elkan (2001). Obtaining calibrated probability estimates from decision trees and naive Bayesian classifiers. ICML 2001.
- key: url:cseweb.ucsd.edu/~elkan/calibrated.pdf, url:cseweb.ucsd.edu//~elkan/calibrated.pdf
- verified: yes — 2026-12-08, full text: naive Bayes scores "typically too extreme" (correlated attributes); binning significantly improves them (Block 6, A7)

### M29. Geirhos, Jacobsen, Michaelis et al. (2020). Shortcut Learning in Deep Neural Networks. Nature Machine Intelligence (perspective).
- key: arxiv:2004.07780
- verified: partial — 2026-12-08, abstract: shortcuts perform well on standard benchmarks but fail to transfer to harder test conditions; "test out of distribution" is not in the abstract

### M30. Hendrickx, Perini, Van der Plas, Meert & Davis (2021). Machine Learning with a Reject Option: A survey.
- key: arxiv:2107.11277
- verified: partial — 2026-12-08, abstract: survey of learning with rejection; Chow's rule is not named in the abstract

### M31. Sahu & Davis (2021). Inter-Domain Fusion for Enhanced Intrusion Detection in Power Systems: An Evidence Theoretic and Meta-Heuristic Approach. MDPI Sensors 2022.
- key: arxiv:2111.10484
- verified: partial — 2026-12-08, abstract: evidence fusion with different combination rules to reduce false alerts in a power-system testbed; the conjunction/disjunction continuum is not in the abstract

### M32. Meiss, Duncan, Gonçalves, Ramasco & Menczer (2009). What's in a Session: Tracking Individual Behavior on the Web. ACM Hypertext 2009.
- key: arxiv:1003.5325
- verified: partial — 2026-12-08, abstract: browsing "cannot be cleanly segmented into sessions using timeouts"; proposes referrer-based logical sessions

### M33. Finizio et al. (2005). Springer LNCS chapter 10.1007/11553595_8 (intrusion detection with a reject option, per a search summary).
- key: doi:10.1007/11553595_8, doi:10.1007/11553595_8.pdf, url:link.springer.com/content/pdf/10.1007/11553595_8.pdf
- verified: no — 2026-12-08, the page redirects to a Springer login; title, authors and claim unread: do not cite

### M38. Mitchell, Wu, Zaldivar, Barnes, Vasserman, Hutchinson, Spitzer, Raji & Gebru (2019). Model Cards for Model Reporting. FAT* 2019.
- key: arxiv:1810.03993
- verified: partial — 2026-12-09, abstract and the nine-section template (via secondary summaries); used for `docs/model-card.md`

### M39. Roelofs, Cain, Shlens & Mozer (2022). Mitigating Bias in Calibration Error Estimation. AISTATS 2022.
- key: arxiv:2012.08668
- verified: partial — 2026-12-09, abstract: equal-mass bins have lower bias than equal-width; bias depends on bin count and sample size

### M40. Kull, Perello-Nieto, Kängsepp, Silva Filho, Song & Flach (2019). Beyond temperature scaling: Obtaining well-calibrated multiclass probabilities with Dirichlet calibration. NeurIPS 2019.
- key: arxiv:1910.12656
- verified: partial — 2026-12-09, abstract: defines classwise calibration (one-vs-rest per class) beside confidence (top-label) calibration

### M41. Nixon, Dusenberry, Zhang, Jerfel & Tran (2019). Measuring Calibration in Deep Learning. CVPR Workshops 2019.
- key: arxiv:1904.01685
- verified: partial — 2026-12-09, abstract: adaptive (equal-mass) binning, classwise calibration error

## Datasets (not counted)


### M34. Hines, Lopez, Hall, Zarfati, Zunger & Kiciman (2024). Defending Against Indirect Prompt Injection Attacks With Spotlighting.
- key: arxiv:2403.14720
- verified: yes — 2026-12-08, abstract: delimiting, datamarking, encoding; attack success > 50 % -> < 2 % on GPT-family models (used for the Block 7 assistant)

### M35. LogJack (2026). Indirect prompt injection through cloud logs against LLM debugging agents.
- key: arxiv:2604.15368
- verified: partial — 2026-12-08, search summary only: injected `curl | bash` executed on 6 of 8 models; read the paper before citing numbers

### M36. Citation-Grounded Code Comprehension: Preventing LLM Hallucination Through Hybrid Retrieval and Graph-Augmented Context (2025).
- key: arxiv:2512.12117
- verified: partial — 2026-12-08, search summary only: about 16 % of answers had hallucinated citations

### M37. CiteCheck: Retrieval-Grounded Detection of LLM Citation Hallucinations in Scientific Text (2026).
- key: arxiv:2605.27700
- verified: partial — 2026-12-08, search summary only: per-reference verification labelled exact / minor / fabricated
### D1. Švábenský, Vykopal, Seda & Čeleda (2021). Dataset of shell commands used by participants of hands-on cybersecurity training. Data in Brief 38.
- key: doi:10.1016/j.dib.2021.107398, zenodo:6670113
- verified: yes — 2026-12-07, Zenodo record (CC BY 4.0, 21,762 records, 275 trainees)

### D2. Mikuláš, Krajčík, Helebrandt & Kotuliak (2026). Deployment of 160 Cowrie SSH honeypot instances across four distinct configurations. Zenodo; Scientific Data.
- key: zenodo:21260400, doi:10.1038/s41597-026-08668-0
- verified: yes — 2026-12-07, Zenodo record (CC BY 4.0; names the Scientific Data DOI); nature.com page needs login

### D3. Sedlar, Kren, Štefanič Južnič & Volk (2020). CyberLab honeynet dataset. Zenodo.
- key: zenodo:3687527
- verified: yes — 2026-12-07, Zenodo record (CC BY 4.0, 10 GB, ~50 Cowrie nodes)

### D4. Dias, Vitorino, Maia, Sousa & Praça (2023). KeyRecs: Keystroke Dynamics Dataset. Zenodo; Data in Brief.
- key: zenodo:7886743, doi:10.1016/j.dib.2023.109509
- verified: yes — 2026-12-07, Zenodo record (CC BY 4.0, 100 participants)

### D5. Feito-Casares, Gómez-Talal & Rojo-Álvarez (2026). Descriptor: Multi-Regional Cloud Honeypot Dataset (MURHCAD).
- key: arxiv:2601.05813
- verified: yes — 2026-12-07, abstract (72 h, Cowrie/Dionaea/SentryPeer); ruled out in Block 4

### D6. Durand et al. Honeypot-based CTF dataset (GitHub mathis-durand/honeypot-based-ctf-dataset, CC0).
- key: url:github.com/mathis-durand/honeypot-based-ctf-dataset
- verified: yes — 2026-12-02 (Block 4), repository read; the paper behind it is X20

---

## Checked, not cited

### X1. Chandola, Banerjee & Kumar (2009). Anomaly Detection: A Survey. ACM Computing Surveys 41(3).
- key: doi:10.1145/1541880.1541882
- verified: yes — 2026-11 (old list); old log-window story (Block 9 decision 1)

### X2. Buczak & Guven (2016). A Survey of Data Mining and ML Methods for Cyber Security Intrusion Detection. IEEE COMST 18(2).
- key: doi:10.1109/comst.2015.2494502
- verified: yes — 2026-11 (old list); old log-window story

### X3. Khraisat, Gondal, Vamplew & Kamruzzaman (2019). Survey of intrusion detection systems. Cybersecurity 2.
- key: doi:10.1186/s42400-019-0038-7
- verified: yes — 2026-11 (old list); old log-window story

### X4. Apruzzese et al. (2023). The Role of Machine Learning in Cybersecurity. ACM DTRAP 4(1).
- key: doi:10.1145/3545574
- verified: yes — 2026-11 (old list); old log-window story

### X5. Ring, Wunderlich, Scheuring, Landes & Hotho (2019). A Survey of Network-based Intrusion Detection Data Sets. Computers & Security 86.
- key: doi:10.1016/j.cose.2019.06.005
- verified: yes — 2026-11 (old list); old log-window story

### X6. Liu, Ting & Zhou (2008). Isolation Forest. IEEE ICDM 2008.
- key: doi:10.1109/icdm.2008.17
- verified: yes — 2026-11 (old list); background only (ADR-003 log-window ML), not in the review

### X7. Zhang, Zulkernine & Haque (2008). Random-Forests-Based Network Intrusion Detection Systems. IEEE TSMC-C 38(5).
- key: doi:10.1109/tsmcc.2008.923876
- verified: yes — 2026-11 (old list); old log-window story

### X8. Kim, Lee & Kim (2014). A novel hybrid intrusion detection method integrating anomaly detection with misuse detection. Expert Systems with Applications 41(4), 1690–1700.
- key: title:kim-lee-kim-2014-hybrid-intrusion-detection
- verified: yes — 2026-11 (old list, no DOI recorded); old log-window story

### X9. Javaid, Niyaz, Sun & Alam (2016). A Deep Learning Approach for Network Intrusion Detection System. EAI ETSS 3(9).
- key: doi:10.4108/eai.3-12-2015.2262516
- verified: partial — 2026-11 (old list, accuracy unchecked); old log-window story

### X10. Shone, Ngoc, Phai & Shi (2018). A Deep Learning Approach to Network Intrusion Detection. IEEE TETCI 2(1).
- key: doi:10.1109/tetci.2017.2772792
- verified: partial — 2026-11 (old list, NSL-KDD numbers unchecked); old log-window story

### X11. Sperotto, Sadre, de Boer & Pras (2009). Hidden Markov Model Modeling of SSH Brute-Force Attacks. DSOM 2009, LNCS 5841, 164–176.
- key: title:sperotto-2009-hmm-ssh-brute-force
- verified: yes — 2026-11 (old list, no DOI recorded); old log-window story

### X12. Hellemons et al. (2012). SSHCure: A Flow-Based SSH Intrusion Detection System. AIMS 2012, LNCS 7279, 86–97.
- key: title:hellemons-2012-sshcure
- verified: yes — 2026-11 (old list, no DOI recorded); old log-window story

### X13. Javed & Paxson (2013). Detecting Stealthy, Distributed SSH Brute-Forcing. ACM CCS 2013.
- key: doi:10.1145/2508859.2516719
- verified: yes — 2026-11 (old list); old log-window story

### X14. Najafabadi et al. (2014). Machine Learning for Detecting Brute Force Attacks at the Network Level. IEEE BIBE 2014 (IEEE Xplore document 7033609).
- key: title:najafabadi-2014-ml-brute-force-network
- verified: partial — 2026-11 (old list; classifiers unchecked); old log-window story

### X15. Lundberg & Lee (2017). A Unified Approach to Interpreting Model Predictions. NeurIPS 2017.
- key: title:lundberg-lee-2017-shap
- verified: partial — 2026-11 (old list, never checked at the source); old log-window story

### X16. Wang, Zheng, Yang & Wang (2020). An Explainable ML Framework for Intrusion Detection Systems. IEEE Access 8.
- key: doi:10.1109/access.2020.2988359
- verified: yes — 2026-11 (old list); old log-window story

### X17. Xu et al. (2024/2025). Large Language Models for Cyber Security: A Systematic Literature Review. ACM TOSEM.
- key: arxiv:2405.04760
- verified: yes — 2026-12-07, abstract: accepted by TOSEM, 185 papers analysed; general LLM-security survey, not our question

### X18. Cermáková & Kütük (2026). Automated ATT&CK Mapping and Adversary Classification in SSH Honeypot Sessions. MSc thesis, Aalborg University.
- key: url:projekter.aau.dk/automated-attampck-mapping-and-adversary-classification-in-ssh-honeypot-sessions-66476c4b.html
- verified: yes — 2026-12-07, AAU page; replacement pool (N11 covers the same question with numbers)

### X19. Ziaie Tabari & Ou (2020). A First Step Towards Understanding Real-world Attacks on IoT Devices.
- key: arxiv:2003.01218
- verified: yes — 2026-12-07, HTML body; the notebook's bot tells ("near-constant delay", "identical command lists") are NOT in this paper: do not cite it for them

### X20. Durand et al. Deception Detected (HAL hal-05559426; NOMS 2026 per a search summary).
- key: url:hal.science/hal-05559426
- alias: hal-05559426, Deception Detected
- verified: no — 2026-12-07, HAL blocks automated reading and search finds no NOMS 2026 entry; cite the dataset (D6) unless you open the HAL page and confirm title, authors and venue

### X21. sessionkind (GitHub kotivahdit/sessionkind).
- key: url:github.com/kotivahdit/sessionkind
- alias: sessionkind
- verified: no — 2026-12-07, not found by search; do not cite

### X22. Kang, Jeong, Sheffey, Datta & Houmansadr (2026). Whose Agent Are You? Multi-Layer Fingerprinting and Attribution of Autonomous Web Agents.
- key: arxiv:2606.20910
- verified: yes — 2026-12-07, abstract; replacement pool

### X23. Xie, Nagasubramaniam, Karamchandani & Zhu (2026). LLM-Based Penetration Testing in the Presence of Honeypots.
- key: arxiv:2609.08093
- verified: yes — 2026-12-07, abstract; replacement pool

### X24. Fang, Bindu, Gupta, Zhan & Kang (2024). LLM Agents can Autonomously Hack Websites.
- key: arxiv:2402.06664
- verified: yes — 2026-12-07, abstract; replacement pool

### X25. Deng et al. (2023/2024). PentestGPT: An LLM-empowered Automatic Penetration Testing Tool.
- key: arxiv:2308.06782
- verified: partial — 2026-12-07, abstract; the USENIX Security 2024 venue is not on the arXiv page; replacement pool

### X26. Wang, Yu & Sun (2026). AgentTrap: Stateful Feedback Deception against Autonomous Penetration Testing Agents.
- key: arxiv:2610.02869
- verified: yes — 2026-12-07, abstract: closed-loop honeypot vs 8 pentest agents, success 95.8 → 79.2 %

### X27. Mayoral-Vilches & Rynning (2025). Cybersecurity AI: Hacking the AI Hackers via Prompt Injection.
- key: arxiv:2508.21669
- verified: yes — 2026-12-07, abstract (prompt injection against AI security agents)

### X28. Merrill et al. (2026). Terminal-Bench: Benchmarking Agents on Hard, Realistic Tasks in Command Line Interfaces.
- key: arxiv:2601.11868
- verified: partial — 2026-12-07, abstract: 89 tasks, frontier agents < 65 %; the Terminus one-tool harness is not in the abstract (from tbench.ai pages)

### X29. Background keys from `docs/research/2026-11-26-improvement-research.md` (identity checked 2026-12-07, not cited)
- key: arxiv:1906.09687, arxiv:2212.04281, arxiv:2412.16264, arxiv:2605.01962, arxiv:2605.22324, arxiv:2606.08649, arxiv:2609.19241, doi:10.3390/network6020023
- verified: yes — 2026-12-07, abstract pages (Huang & Zhu APT games; Galinkin et al. noisy security game; Zhang et al. continual NIDS; FIRCE; STRAL; CEF-Log; Li conformal NIDS; Mchina et al. zero-day IDS)

### X30. Withdrawn paper (never cite)
- key: arxiv:2512.05069
- verified: no — 2026-12-07, arXiv shows v2 WITHDRAWN by the authors (2026-04-02)

### X31. Pages that could not be read (2026-12-07)
- key: url:air.unimi.it/retrieve/dfb5ca6f-adb0-468b-93d5-16454650ace2/1-s2.0-S0950705121003373-main.pdf, url:iacis.org/iis/2026/3_iis_2026_491-506.pdf, url:ceur-ws.org/Vol-3962/paper42.pdf, url:peerj.com/articles/cs-2975, url:www.nature.com/articles/s41598-023-48845-4, url:link.springer.com/article/10.1007/s10207-026-01221-5, doi:10.1007/s10207-026-01221-5
- verified: no — 403, login wall or unreadable PDF; none is needed for the report

### X32. Chakravorty & Elsayed (2026). Empirical Evaluation of ML for Cloud Cryptojacking Detection.
- key: arxiv:2610.20658
- verified: yes — 2026-12-07, abstract; the notebook's "one-feature lookup screen" is NOT in the abstract: do not cite it for that
