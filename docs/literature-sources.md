# Literature review — source notes (26 papers)

These are **research notes, not report text**. Each entry is bullet points: what the paper did, what it found, and how it connects to SentinelAI. Write the review prose yourself from these notes (course rule: AI-generated text ≤ 40%).

**How to read the markers**
- ✅ means the fact was confirmed from the paper or its official abstract or listing (November 2026).
- ⚠️ means it comes from a secondary source, or still needs checking in the paper before you cite it. Every number marked ⚠️ must be checked against the PDF.

Suggested structure for the review: six themes (A–F below). Each theme ends with a "so what for us" line, which is where your own argument goes.

---

## A. Foundations: intrusion detection, anomaly detection, surveys

**1. Denning (1987). An Intrusion-Detection Model.** *IEEE Transactions on Software Engineering*, SE-13(2), 222–232.
- The founding paper of anomaly-based IDS. It models "normal" user behaviour statistically and flags deviations from it.
- Introduces the two classic families: misuse (signatures) and anomaly (deviation from a profile).
- **For us:** our rules are the misuse side and the Isolation Forest is the anomaly side. Our design sits directly in this tradition.

**2. Chandola, Banerjee & Kumar (2009). Anomaly Detection: A Survey.** *ACM Computing Surveys*, 41(3), Article 15. DOI 10.1145/1541880.1541882 ✅
- Groups anomaly-detection techniques by approach (classification-, nearest-neighbour-, clustering-, statistical- and information-theoretic-based) and states the assumptions each one relies on ✅.
- Covers the advantages, disadvantages and computational cost of each category ✅.
- **For us:** use it to justify choosing an isolation-based method, and for vocabulary (point anomaly versus contextual anomaly). A slow attack is a contextual anomaly: each event looks normal, and only the timing pattern is not.

**3. Buczak & Guven (2016). A Survey of Data Mining and Machine Learning Methods for Cyber Security Intrusion Detection.** *IEEE Communications Surveys & Tutorials*, 18(2), 1153–1176. DOI 10.1109/COMST.2015.2494502 ✅
- A survey of ML and data-mining methods for intrusion detection, focused on highly cited papers ✅. It also covers datasets and the computational complexity of methods ✅.
- **For us:** the standard reference when you introduce ML for intrusion detection. Use it to place Random Forest and anomaly detection among the common methods.

**4. Khraisat, Gondal, Vamplew & Kamruzzaman (2019). Survey of intrusion detection systems: techniques, datasets and challenges.** *Cybersecurity*, 2, Article 20. DOI 10.1186/s42400-019-0038-7 ✅ (open access)
- Taxonomy: signature-based versus anomaly-based IDS ✅. Reviews the datasets used for evaluation and the techniques attackers use to evade detection ✅.
- **For us:** a recent, open-access taxonomy to cite in the Introduction. Evasion is our theme: slow attacks evade threshold rules.

**5. Sommer & Paxson (2010). Outside the Closed World: On Using Machine Learning for Network Intrusion Detection.** *IEEE Symposium on Security and Privacy*, 305–316. DOI 10.1109/SP.2010.25 ✅
- Asks why ML is rarely deployed in real IDS despite heavy research ✅.
- Key arguments: ML is better at finding similarity than at spotting novelty, and errors are very costly in intrusion detection ✅. It also discusses the semantic gap (alerts that do not explain themselves) and the difficulty of sound evaluation.
- **For us:** one of the most important papers for the Discussion. It justifies (a) why our AI explains every alert, (b) why AI blocks are short and reversible (errors are costly), and (c) why we report limitations honestly.

**6. Arp, Quiring, Pendlebury, Warnecke, Pierazzi, Wressnegger, Cavallaro & Rieck (2022). Dos and Don'ts of Machine Learning in Computer Security.** *31st USENIX Security Symposium*, 3971–3988 ✅ (Distinguished Paper Award ✅)
- Reviewed 30 papers from top security conferences and found ML pitfalls common ✅. Identifies 10 pitfalls with recommendations ✅.
- ⚠️ Read the pitfall list in the paper. Several apply to us: lab-only evaluation, inappropriate baselines, data snooping and spurious correlations.
- **For us:** use it to judge our own evaluation. What we did right: held-out test seeds, a validation seed for the threshold, a naive baseline, and a leave-one-attack-type-out test. What we can't fully avoid: synthetic data (lab-only evaluation), and the typo-streak pattern added after seeing a real log (a form of data snooping, disclosed in `ai-impact.md`).

**7. Apruzzese, Laskov, Montes de Oca, Mallouli, Búrdalo Rapa, Grammatopoulos & Di Franco (2023). The Role of Machine Learning in Cybersecurity.** *ACM Digital Threats: Research and Practice*, 4(1), Article 8. DOI 10.1145/3545574 ✅
- A broad view of ML in security. Compares ML-based detection with human-driven methods and discusses problems that hold back real deployments ✅. Includes two industrial case studies ✅.
- **For us:** supports the human-in-the-loop "review" outcome. ML assists people rather than replacing them.

## B. Datasets and benchmarks

**8. Tavallaee, Bagheri, Lu & Ghorbani (2009). A Detailed Analysis of the KDD CUP 99 Data Set.** *IEEE CISDA 2009*. DOI 10.1109/CISDA.2009.5356528 ✅
- Finds two problems in KDD'99: a huge number of redundant records, and difficulty levels that inflate accuracy ✅. Proposes **NSL-KDD** ✅.
- KDDTest+ has 22,544 records ✅ (matches our study). KDDTest-21 is a harder subset with records that all 21 of their learners classified correctly removed ✅ (via Andalib & Vakili).
- They benchmark 7 Weka learners (J48, Naive Bayes, NBTree, Random Forest, Random Tree, MLP, SVM) with default settings ✅.
- ⚠️ The accuracy per learner is shown **in a figure (Fig. 4)**, not in a table. Read the values off the figure for our comparison table below.
- **For us:** the dataset paper we must cite for NSL-KDD. It also explains why our test accuracy (~78–80%) is lower than the 98–99% many papers report: KDDTest+ contains attack types not seen in training.

**9. Ring, Wunderlich, Scheuring, Landes & Hotho (2019). A Survey of Network-based Intrusion Detection Data Sets.** *Computers & Security*, 86, 147–167. DOI 10.1016/j.cose.2019.06.005 ✅
- Defines 15 properties for judging whether a dataset suits an evaluation, grouped into 5 categories ✅. Reviews existing datasets and traffic generators ✅.
- **For us:** use it to explain why NSL-KDD is dated, and why we also built a lab with real captured SSH logs plus seeded synthetic traffic. Our synthetic generator counts as a "traffic generator" in their terms.

## C. The algorithms we use

**10. Liu, Ting & Zhou (2008). Isolation Forest.** *IEEE ICDM 2008*, 413–422. DOI 10.1109/ICDM.2008.17 ✅ (extended version: *ACM TKDD* 6(1), 2012)
- Isolates anomalies directly instead of profiling normal points. Anomalies are "few and different", so random splits isolate them in fewer steps ✅.
- Linear time with low memory. Compares well with ORCA, LOF and Random Forest on AUC and speed. Works when the training set contains no anomalies ✅.
- **For us:** this is exactly why we use it. We train on normal traffic only, because production has no labelled attacks. It is also cheap enough to score every event live.

**11. Breiman (2001). Random Forests.** *Machine Learning*, 45(1), 5–32 ✅ (cited in Andalib & Vakili's reference list)
- An ensemble of decision trees built on random feature subsets and bootstrap samples. The forest's majority vote gives a class probability.
- **For us:** our decider. Its probability output is P(attack), which we threshold for the block decision.

**12. Zhang, Zulkernine & Haque (2008). Random-Forests-Based Network Intrusion Detection Systems.** *IEEE Transactions on Systems, Man, and Cybernetics, Part C*, 38(5), 649–659. DOI 10.1109/TSMCC.2008.923876 ✅
- Three frameworks built on Random Forest: misuse detection, anomaly detection (outliers relative to learned service patterns), and a **hybrid** of the two ✅. Claims better performance than the best KDD'99 results ✅.
- **For us:** a direct precedent for Random Forest in IDS, and for hybrid misuse plus anomaly detection.

**13. Kim, Lee & Kim (2014). A novel hybrid intrusion detection method integrating anomaly detection with misuse detection.** *Expert Systems with Applications*, 41(4), 1690–1700 ✅
- **Hierarchically** combines a misuse model (decision tree) with anomaly models (one-class SVM), instead of merging outputs from separately trained models ✅. Evaluated on NSL-KDD ✅.
- Reports better detection of both known and unknown attacks with a low false-positive rate, and lower training and test time ✅ (from the abstract). ⚠️ Take the numbers from the paper.
- **For us:** **the closest design to ours.** Both are two-stage hybrids. The difference: they use anomaly detection *after* misuse detection to find unknown attacks, while we use the anomaly detector first to flag, and a supervised classifier second to *decide on action*. A strong comparison point for the Discussion.

## D. ML results on NSL-KDD (for the "comparison with literature" section)

**14. Yin, Zhu, Fei & He (2017). A Deep Learning Approach for Intrusion Detection Using Recurrent Neural Networks.** *IEEE Access*, 5, 21954–21961 ✅
- RNN-IDS, a classical RNN tested on NSL-KDD for binary and 5-class tasks. Reported as better than J48, ANN, Random Forest and SVM ✅.
- Binary accuracy **83.28% on KDDTest+** and **68.55% on KDDTest-21** (80 hidden nodes, learning rate 0.1). ⚠️ Confirmed via Andalib & Vakili (2020), which quotes these figures; check the original Table.
- **For us:** a deep-learning reference point. Our Isolation Forest reaches 80.2% on KDDTest+ without any attack labels.

**15. Javaid, Niyaz, Sun & Alam (2016). A Deep Learning Approach for Network Intrusion Detection System.** *EAI Endorsed Transactions on Security and Safety*, 3(9). DOI 10.4108/eai.3-12-2015.2262516 ✅
- Self-taught learning: a sparse autoencoder learns features without labels, then softmax regression classifies. Tested on NSL-KDD ✅.
- ⚠️ A secondary survey reports >98% accuracy. That is most likely cross-validation on the *training* data, not KDDTest+. Check in the paper which figure is the KDDTest+ binary result before comparing.
- **For us:** shows why you must compare like with like: same test split, same binary task.

**16. Shone, Ngoc, Phai & Shi (2018). A Deep Learning Approach to Network Intrusion Detection.** *IEEE Transactions on Emerging Topics in Computational Intelligence*, 2(1), 41–50. DOI 10.1109/TETCI.2017.2772792 ✅
- A non-symmetric deep autoencoder (unsupervised feature learning) stacked with a **Random Forest** classifier ✅. Evaluated on KDD'99 and NSL-KDD ✅.
- 97.85% accuracy on KDD Cup '99 ⚠️ (secondary summary). Get the NSL-KDD figures from the paper.
- **For us:** another unsupervised-plus-Random-Forest combination, as in our two stages.

**17. Andalib & Vakili (2020). An Autonomous Intrusion Detection System Using an Ensemble of Advanced Learners.** *28th Iranian Conference on Electrical Engineering (ICEE)*. arXiv:2001.11936 ✅
- An ensemble of GRU, CNN and Random Forest for zero-day attacks with little human input ✅.
- **87.28% on KDDTest+** and **76.61% on KDDTest-21** ✅. Their KDDTest+ confusion matrix: 9,230 normal correctly classified and 480 false alarms; 10,446 attacks caught and 2,387 missed ✅.
- **For us:** a recent ensemble reference point. Their recall on KDDTest+ is 0.81 (10,446 / 12,833), against 0.708 for our Isolation Forest and 0.631 for our Random Forest.

## E. SSH brute force and stealthy attacks (our attack domain)

**18. Sperotto, Sadre, de Boer & Pras (2009). Hidden Markov Model Modeling of SSH Brute-Force Attacks.** *DSOM 2009*, LNCS 5841, 164–176 ✅
- Models SSH brute-force attacks as flow time series with Hidden Markov Models, then uses the model to generate synthetic traces as ground truth for evaluating defences ✅.
- Describes attacks as having three phases (scanning, brute force, die-off) ✅ (via the SSHCure paper).
- **For us:** academic precedent for evaluating with **synthetic attack traffic**, as our `synth.py` does. Cite it to defend the method.

**19. Hellemons, Hendriks, Hofstede, Sperotto, Sadre & Pras (2012). SSHCure: A Flow-Based SSH Intrusion Detection System.** *AIMS 2012*, LNCS 7279, 86–97 ✅
- Flow-based (NetFlow) detection of SSH attacks in real time, built as an NfSen plugin with a GUI ✅. Can identify compromised targets, i.e. distinguish successful from failed attacks ✅.
- **For us:** works at the network-flow level, while we read the server's own auth logs. Log-based detection sees usernames and success or failure directly, but needs access to the host. A good contrast for your related-work comparison.

**20. Javed & Paxson (2013). Detecting Stealthy, Distributed SSH Brute-Forcing.** *ACM CCS 2013*, 85–96. DOI 10.1145/2508859.2516719 ✅
- Targets attacks where **many hosts each make only a few attempts**, so no single source looks suspicious ✅. Uses change-point detection on a site-wide aggregate to find the attack window, then finds the coordinated sources ✅. Based on years of logs from Lawrence Berkeley National Laboratory ✅.
- **For us:** **the most important related paper for our "stealth" claim, and our main limitation.** We catch *low-and-slow from one source*. We do *not* catch *distributed* stealth attacks (many IPs, one or two attempts each), because our features are per IP. Say this explicitly in Limitations and Future Work.

**21. Najafabadi, Khoshgoftaar, Kemp, Seliya & Zuech (2014). Machine Learning for Detecting Brute Force Attacks at the Network Level.** *IEEE BIBE 2014*, Boca Raton. IEEE Xplore document 7033609 ✅
- ML classifiers on network-flow features to detect SSH brute force, with data from a production network ✅. Studies whether port numbers as features change model behaviour ✅.
- ⚠️ Get the classifiers and metrics from the paper.
- **For us:** an ML-for-SSH precedent. Theirs is flow-level and supervised; ours is log-level, with anomaly detection plus a supervised classifier.

## F. Explanation, alert fatigue, and LLMs in security

**22. Lundberg & Lee (2017). A Unified Approach to Interpreting Model Predictions.** *Advances in Neural Information Processing Systems 30 (NeurIPS 2017)*, 4765–4774
- SHAP: per-prediction feature attributions grounded in Shapley values from game theory.
- **For us:** the standard explanation method. Ours is simpler: z-scores against normal traffic, which are fast, model-agnostic and easy to read. Mention SHAP as future work for explaining the Random Forest decision itself.

**23. Wang, Zheng, Yang & Wang (2020). An Explainable Machine Learning Framework for Intrusion Detection Systems.** *IEEE Access*, 8, 73127–73141. DOI 10.1109/ACCESS.2020.2988359 ✅
- Uses SHAP for both local explanations (individual decisions) and global ones (feature importance, and how feature values relate to attack types). Tested on NSL-KDD ✅. Claims the first use of SHAP for IDS ✅.
- **For us:** shows explainability is an active research need in IDS. Our "Why the AI flagged it" panel is a lightweight local explanation.

**24. Alahmadi, Axon & Martinovic (2022). 99% False Positives: A Qualitative Study of SOC Analysts' Perspectives on Security Alarms.** *31st USENIX Security Symposium*, 2783–2800 ✅
- Interviews with 21 security practitioners about alarm quality ✅. Finds that most "false positives" are really benign triggers: technically correct alarms caused by legitimate behaviour ✅.
- Proposes five properties alarms need: Reliable, Explainable, Analytical, Contextual, Transferable ✅.
- **For us:** strong support for two choices. (a) Explanations on every alert ("Explainable", "Contextual"). (b) The review queue is a real cost: 287 of 1,000 normal users in our test reach review, and this paper shows why that matters to analysts. Our "typo streak" users are exactly a "benign trigger".

**25. Greshake, Abdelnabi, Mishra, Endres, Holz & Fritz (2023). Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection.** arXiv:2302.12173 (also *AISec '23*) ✅ ⚠️ check the venue
- **Indirect prompt injection:** an attacker plants instructions in data the LLM later reads, and controls the LLM without direct access ✅. Demonstrated on Bing Chat (GPT-4) and code-completion tools; effective mitigations were lacking ✅.
- **For us:** **the reason our LLM never sees raw log text.** Usernames and URL paths are attacker-controlled, so a username like "ignore previous instructions…" is exactly this attack. Also the reason the LLM never makes decisions.

**26. Xu et al. (2024). Large Language Models for Cyber Security: A Systematic Literature Review.** arXiv:2405.04760; *ACM Transactions on Software Engineering and Methodology* ✅
- A systematic review of LLM use in security: vulnerability detection, malware analysis, **network intrusion detection** and phishing ✅. Flags small, narrow datasets and interpretability as open challenges ✅.
- ⚠️ The number of analysed papers differs between versions (127 versus 185). Cite the version you read.
- **For us:** situates our LLM component. We use the LLM for explanation, not detection, which avoids the reliability problems the review raises.

---

## Comparison with the literature (feeds report item 7 and the Discussion)

### 1. Numbers: NSL-KDD, binary task (normal vs attack), trained on KDDTrain+, tested on KDDTest+

| Work | Method | KDDTest+ accuracy | Needs attack labels? | Status |
|------|--------|-------------------|----------------------|--------|
| **Ours** (`ml_study/results.md`) | Isolation Forest (trained on normal only) | **80.2%** (F1 0.803, AUC 0.936) | **No** | ✅ our result |
| **Ours** | Random Forest | 77.9% (AUC 0.960, precision 0.969) | Yes | ✅ our result |
| **Ours** | Logistic Regression / Linear SVM | 75.4% / 75.1% | Yes | ✅ our result |
| Tavallaee et al. 2009 | 7 Weka learners incl. Random Forest, SVM, J48 | ⚠️ read from their Fig. 4 | Yes | fill in |
| Yin et al. 2017 | RNN-IDS (deep learning) | 83.28% | Yes | ⚠️ via secondary source |
| Andalib & Vakili 2020 | GRU + CNN + Random Forest ensemble | 87.28% | Yes | ✅ |
| Javaid et al. 2016 | Self-taught learning | ⚠️ check | Partly (unsupervised features) | fill in |

Talking points (write these in your own words):
- Our *supervised* models land in the same range as the classical baselines and below deep learning and ensembles (83–87%). That's expected: we used default hyperparameters and no feature engineering, because NSL-KDD was a benchmarking study, not our main system.
- Our *unsupervised* Isolation Forest beats our own supervised models, and comes within about 3 points of a deep RNN **without using a single attack label**. Combined with KDDTest+'s unseen attack types, this is the argument for anomaly detection as stage 1.
- Be careful with the 98–99% figures you'll see in many papers: they are usually measured on training data or random splits, not the official KDDTest+ (Tavallaee explains why).

### 2. Design: our system versus the closest related work

| Aspect | Related work | SentinelAI |
|--------|-------------|------------|
| Hybrid structure | Kim et al. 2014: misuse first, then anomaly finds unknown attacks. Zhang et al. 2008: Random Forest misuse + outlier anomaly | Rules for clear-cut attacks; anomaly detector **flags**, Random Forest **decides**; humans review uncertain cases |
| Stealthy SSH | Javed & Paxson 2013: distributed (many IPs), site-wide change-point detection | Single-source low-and-slow, per-IP windows (120 s + 900 s). Distributed attacks are **not** covered (limitation) |
| Data source | SSHCure, Najafabadi: network flows | Host auth logs: sees usernames and success/failure, needs host access |
| Synthetic evaluation | Sperotto 2009: HMM-generated SSH traces as ground truth | Seeded generators, held-out seeds, plus real captured logs |
| Explanation | Wang 2020 / Lundberg 2017: SHAP | z-scores against normal traffic plus an LLM summary. SHAP is future work |
| Alert burden | Alahmadi 2022: analysts drown in benign triggers | Measured: 9/1000 brief false blocks, 287/1000 to review |
| LLM safety | Greshake 2023: indirect prompt injection | The LLM sees only structured facts, never raw log text, and never decides |
| Evaluation pitfalls | Arp 2022, Sommer & Paxson 2010 | Held-out seeds, validation-calibrated threshold, naive baseline, leave-one-attack-type-out; synthetic data and one post-hoc fix disclosed |

---

## Still to do (you)
- [ ] Read Tavallaee Fig. 4 and fill in the baseline accuracies.
- [ ] Check every ⚠️ number in the original PDF.
- [ ] Pick a citation style (IEEE numeric is usual for engineering) and format the references.
- [ ] Write the review in your own words, theme by theme.
- [ ] Optional: add 2–4 papers on topics you personally find interesting, to make the review clearly yours.
