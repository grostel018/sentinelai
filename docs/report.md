# SentinelAI — Project Report

*An AI agent that detects and responds to intrusions, automatically.*

**Course:** Artificial Intelligence · **Type:** automated log analysis with an AI assistant
**Status:** working prototype · **Last updated:** 2026-10-18

---

## Summary

SentinelAI is an automated security guard for a server. It watches the server's logs in real time, decides when an IP address is attacking, and blocks that IP at the firewall on its own — then explains what happened in plain English. It combines three kinds of logic: fixed **rules** for the obvious attacks, a **machine-learning model** for the stealthy ones the rules miss, and a **language model** that explains incidents and answers questions. The rules make the blocking decisions; the AI advises and explains, and is never allowed to block on its own, for safety.

The project is a working lab prototype, demonstrated end to end: a real attack from an attacker machine is detected and blocked within about a second, and the block expires by itself.

> **Contribution.** The contribution is *not* the automatic blocking — that is a solved problem (e.g. Fail2ban). It is **(1) a comparative evaluation of rule-based, machine-learning, and fused detection on the same data, and (2) a safety architecture for using AI in automated response**, in which the AI detects, scores, and explains, but is never permitted to act on its own. In one line: *this project is a study of how to combine rules and AI for intrusion response safely, not just an IDS.*

---

## 1. What it is

Think of it as a security guard that never sleeps, watching one server. It runs a continuous loop — **watch → understand → decide → act → explain** — which is the "agent" pattern: it *perceives* its environment (the logs), *reasons* about what it sees (rules + ML + LLM), and *acts* on the world (the firewall).

- **Watch.** The server constantly writes logs — every login attempt, every web request. SentinelAI tails those files live, catching each new line as it is written, and keeps working even when the server rotates its logs.
- **Understand.** A raw log line is just text (`"Failed password for testuser from 192.168.56.20"`). The parser turns it into structured facts: who (IP), what (a failed login), when (timestamp). Only then can the system reason about it.
- **Decide.** Rules catch the obvious ("many failures from one IP in seconds = brute force"). The ML model catches what rules miss, such as a slow attacker who spaces attempts out to stay under the rules' radar.
- **Act.** When confident, it blocks the attacker's IP at the firewall automatically, and the block expires on its own after a set time, so a mistake heals itself. It can never block the administrator (a protected list is enforced).
- **Explain.** A language model writes a plain-English explanation of each incident and powers a chatbot, so a human can ask "why was this IP blocked?" and get an answer instead of reading raw logs.

### 1.1 Why "agent" is the right frame

SentinelAI is deliberately built as an **AI agent**: an entity that **perceives** its environment, **reasons** about it, and **acts** on it, in a continuous loop.

- **Perceive** — it reads the server's logs as they are written.
- **Reason** — it combines three signals: rules, a machine-learning anomaly score, and a language model's judgment.
- **Act** — it changes the firewall, and it explains itself to a human.

The interesting design decision is **where the boundary between "reason" and "act" is drawn**. An agent that can both decide and act is powerful but dangerous — a wrong decision in security means locking out real users or leaving an attacker in. So SentinelAI draws the line on purpose. **Rules act on clear-cut attacks. The AI acts on the grey zone the rules cannot see, but only when a second model is confident it is an attack, and only with a short block that undoes itself. When the AI is unsure, a human decides.** The LLM never acts; it only explains. This graded boundary is the part of the design worth defending: the AI gets authority in proportion to its measured confidence, and every AI action is cheap to reverse.

## 2. The problem

Any server exposed to the internet is attacked constantly by automated tools. Watching logs by hand does not scale, and simple tripwire tools miss anything that doesn't fit a fixed pattern — especially slow, patient attacks. SentinelAI's goal is to automate the whole watch-detect-block loop, and to use AI both to catch the subtle attacks and to make the result understandable to a non-expert.

The research contribution is not the blocking itself (that is a solved problem) but **the evaluation** — measuring how rules, ML, and the two combined compare — and **the safety design** around the AI.

## 3. How it works (architecture)

```
   attacker                 victim server
   (Kali)        ─────▶   sshd / nginx write logs
                                   │
                                   ▼
                          tailer   — reads new log lines live, survives rotation
                                   ▼
                          parser   — raw line → structured Event (who/what/when)
                                   ▼
                          database — stores every event and incident (SQLite)
                                   ▼
            ┌────────── detector (rules) ──────────┬──── ML stage 1: DETECT (Isolation Forest) ────┐
            ▼                                       ▼                                             
      incident raised                         ml_anomaly raised ─▶ ML stage 2: DECIDE (Random Forest, P(attack))
            │                                       │
            ▼                                       ▼
      responder (policy) ── rules block clear-cut attacks; AI blocks if P(attack) ≥ threshold (120 s),
            │               otherwise "review" for a human ──▶ enforcer (nftables) ── block IP, auto-expire
            ▼
      EXPLAIN — ML names the unusual behaviour; LLM explains what happened, why, and what was done
            │
            ▼
      dashboard — live events, incidents, blocked IPs, threat level, assistant
```

Each stage does one job and hands a clean result to the next. Because everything downstream works on structured events, the parser is the keystone of the whole system.

## 4. The AI components

SentinelAI uses two different kinds of AI, each doing a job it is suited to.

### 4.1 Machine learning — the anomaly detector

- **Model:** an Isolation Forest, an unsupervised anomaly-detection algorithm. It learns what *normal* traffic looks like and flags anything unlike it.
- **Features:** each source IP's recent behaviour is turned into numbers — how many attempts, how fast, what fraction failed, how many distinct usernames, the timing between attempts. A human mistyping a password looks very different from an automated tool on these axes.
- **Training:** trained on *benign* traffic only (on the desktop), then shipped as a small model file. A threshold is set from the benign scores.
- **Role:** it runs as a live detector, scoring every IP over two windows: 2 minutes of all traffic, and 15 minutes of SSH logins only, which catches attackers who wait minutes between guesses. When an IP looks anomalous even though no rule fired, it raises an `ml_anomaly` alert. This is how the system catches slow attacks that stay under the rule thresholds.
- **Explanation:** each alert lists the features furthest from normal traffic, measured in standard deviations from the normal training data. For example: "100% of logins failed (normal: 7%)".

### 4.1b Machine learning — the decider

- **Why it is needed:** "unusual" is not the same as "malicious". In testing, the anomaly detector also flagged most long but normal admin sessions. Blocking on the anomaly score alone would lock out real users.
- **Model:** a Random Forest trained on labelled normal and attack windows. For every IP the detector flags, it estimates P(attack).
- **Decision:** if P(attack) is at or above a threshold, the AI blocks the IP for 120 seconds. Otherwise the alert goes to a human for review. The threshold is calibrated on separate validation traffic, replayed through the live system, so that no normal user in that traffic would have been blocked.
- **Measured effect:** see `docs/ai-impact.md`. It compares rules only, ML that only alerts, and ML that decides, on unseen test traffic and on the real captured logs.

### 4.2 The language model — triage and the assistant

- **Triage:** for every incident, an LLM writes a one- or two-sentence plain-English explanation shown on the dashboard.
- **Assistant (chatbot):** a read-only chatbot answers questions about the live security state ("why was this IP blocked?", "who is the top attacker?").
- **Where it runs:** a local model (Ollama) or a free hosted model (OpenRouter), with a fallback chain — cache, then model, then a built-in template — so it keeps working offline and never blocks the demo if the internet drops.

### 4.3 Safety: authority in proportion to confidence

This is the most important design decision (ADR-003). **The ML may block, but only within limits.** It blocks only grey-zone attacks, only when the second model is confident, and only for 120 seconds. When it is unsure, the alert goes to a human for review. A later, shorter block never cuts an earlier, longer one short. The LLM never decides anything. Two more safeguards protect the AI layer:

- The LLM only ever sees **structured facts** (counts, severities, timestamps, the decision taken, the names of the unusual features), never raw log text. Because usernames and paths are attacker-controlled, this prevents an attacker from hiding instructions in a username to hijack the AI (a prompt-injection attack).
- The one component that touches the firewall validates every request, refuses to block the administrator or the server itself, and caps every block's lifetime, so a wrong decision always heals itself.

## 5. Evaluation and results

SentinelAI was evaluated by comparing four approaches — a naive baseline, the rules, the ML scorer, and the two fused — on labelled data. The model is trained on benign traffic from one seed and tested on **different seeds it never saw**; results are averaged over 5 test seeds. The full methodology, per-attack-type breakdown, ROC/PR curves, and detection-delay analysis are in **[`docs/evaluation.md`](evaluation.md)**.

**Overall (mean ± std over 5 held-out seeds):**

| model | precision | recall | FPR | F1 |
|-------|-----------|--------|-----|----|
| baseline | 1.00 | 0.65 | 0.00 | 0.79 |
| rules    | 1.00 | 0.71 | 0.00 | 0.83 |
| ml       | 0.92 | 0.84 | 0.07 | 0.88 |
| fused    | 0.93 | 1.00 | 0.07 | 0.97 |

The ML scorer's threshold-independent quality is **ROC AUC = 0.955** and **PR average-precision = 0.962**.

**The key finding — rules and ML are complementary, quantified by attack type:**

| attack type | rules recall | ML recall |
|---|---|---|
| fast brute force, enumeration, credential stuffing, web recon | **1.00** | varies |
| slow brute force | 1.00 | 0.91 |
| **stealth (slow) brute force** | **0.00** | **1.00** |
| **very-slow brute force** | **0.00** | **1.00** (offline) |
| user enumeration | 1.00 | **0.00** |

Neither approach dominates. The rules own fast, bursty, and enumeration attacks; the ML owns the slow brute force the rules can't see; and each misses something the other catches (the ML, for instance, does not flag user enumeration). **Fusing them (rules OR ml) reaches 1.00 recall** at an acceptable 7% false-positive rate. This is a more credible, defensible claim than "ML beats rules," and it is the project's central result.

One honest nuance the evaluation surfaces: the ML *model* can distinguish very-slow attacks (its score separates them), but the *live* detector's time window is too short to accumulate enough events to react in time — a tunable limitation, documented in `docs/evaluation.md`.

## 6. Real-world applications

This is a small version of what the security industry calls intrusion detection/prevention (IDS/IPS) and security automation (SOAR).

- **Protecting internet-facing servers.** Any server with SSH or a website open is attacked constantly; a tool like this auto-blocks attackers so a human need not watch logs. The closest real tool is Fail2ban, which does the rule-based part; SentinelAI adds the ML and the AI explanations.
- **Small teams with no security staff.** A startup or solo admin cannot watch logs 24/7. An agent that detects, blocks, and *explains* in plain English lets a non-expert stay in control.
- **Reducing alert fatigue in a Security Operations Centre.** Large teams drown in alerts; AI triage that ranks incidents, explains them, and catches subtle slow attacks is exactly what "AI SOC analyst" products are being built for today.
- **Catching stealthy attacks.** The evaluation shows the real gap: low-and-slow attacks slip past fixed rules, and the ML closes that gap.
- **A conversational security assistant.** Asking "what's attacking us and why?" and getting a real answer is a capability companies are actively building.

## 7. Limitations and future work

This is a working lab prototype, not production software. Honest limitations:

- It watches **one server**; a real deployment would handle many.
- The ML is trained on limited lab data; real use would need far more varied traffic and tuning.
- It is not yet packaged as a hardened, always-on service.
- The free hosted LLM is rate-limited; the local model and cache cover this for the demo.

Future work: run it as a proper service, train the ML on real-world traffic, support multiple servers, add a feedback loop so analysts can correct the AI, and harden the enforcer (a privileged daemon rather than a sudo helper). The longer-term goal is to turn this into an installable tool.

## 7.1 Honest positioning (for the defense)

It helps to be clear about what in this project is strong and what is modest, rather than overclaiming.

**What makes it a strong project:**
- Real systems engineering with real-world concerns (log rotation and inode tracking, privilege separation, a self-expiring firewall, startup reconciliation between stored state and the live firewall).
- Genuine security depth (nftables, journald/PAM log formats, ATT&CK mapping, least-privilege design, and defenses against prompt injection and SQL injection).
- Two AI techniques integrated with judgment (unsupervised anomaly detection + an LLM agent) behind a deliberate safety boundary.
- A real evaluation with an **honest** result — including where ML *loses* — plus engineering discipline (178 tests, offline reproducible replay, config over constants, ADRs).

**What is modest, and how it is framed honestly:**
- The automatic blocking is **not novel** — it is Fail2ban territory. The novelty is in the evaluation and the safety architecture, not the blocking.
- The ML is deliberately simple (Isolation Forest on hand-crafted features) and trained on lab data. On the synthetic set the rules already score perfectly, and the stealth scenario is constructed to expose the rules' blind spot; this is stated plainly and is a limitation, not a hidden result.
- The LLM layer is integration (calling a model), not new machine learning — appropriate for an agent-focused AI course, and labelled as such.
- It protects a single server in a lab, and is not production-hardened.

**The one-sentence positioning:** this is a *study of how to combine rule-based and AI-based detection for automated intrusion response safely*, evaluated honestly — not a claim to have invented intrusion prevention.

## 8. How it was built (engineering)

- Written in Python, standard library where possible (the dashboard needs no web framework and runs offline).
- **178 automated tests**, including tests that replay real captured attack logs and tests for the safety rules (SQL-injection safety, prompt-injection resistance, the firewall whitelist).
- **Offline replay:** any saved log can be replayed through the full pipeline deterministically, so detection is reproducible and testable without the VMs.
- **Startup reconciliation:** on restart the system repairs any difference between its records and the live firewall.
- Key design decisions are recorded as ADRs (the event schema; how the firewall is changed safely).

## Appendix — how to run it

- **Offline demo (no VMs):** `python3 victim/sentinel.py --no-llm --replay victim/logs/ssh-bruteforce-01.log`
- **Demo (no VMs):** `python victim/dashboard.py --demo`, then open `http://127.0.0.1:8787/`. **Live lab demo (desktop):** `bash deploy/demo-shots.sh`.
- **Train the ML and reproduce the evaluation:** `python3 victim/ml_train.py && python3 victim/evaluate.py`
- **Run the tests:** `python -m unittest discover -s victim/tests`
