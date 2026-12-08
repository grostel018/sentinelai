# SentinelAI — Presentation

*A mini slide deck with talking points. ~8–10 minutes. Each "Slide" is one slide; "Say" is roughly what to say out loud.*

---

### Slide 1 — Title

**SentinelAI**
An AI agent that detects and stops intrusions, automatically.
*[Your name] · Artificial Intelligence course · 2026*

> **Say:** "This is SentinelAI, a security tool I built for the AI course. It's an AI agent that watches a server, catches attacks, and blocks them on its own — and it explains what it did in plain English."

> **Contribution (say this early, and again at the end):** "The point of the project isn't the blocking — that's a solved problem. It's two things: a fair comparison of rules vs machine learning vs both together, and a safe way to put AI in charge of *detecting* attacks while never letting it act on its own."

---

### Slide 2 — The problem

- Any server on the internet is attacked constantly by automated tools.
- Watching logs by hand doesn't scale.
- Simple tripwire tools miss anything that doesn't fit a fixed pattern — especially *slow* attacks.

> **Say:** "If you put a server online, bots start trying to break in within minutes. Nobody can watch logs 24/7, and the basic tools only catch obvious attacks. I wanted something that automates the whole thing and uses AI to catch the subtle attacks too."

---

### Slide 3 — The idea: an AI agent

An agent that **perceives → reasons → acts**:

- **Perceive** — read the logs as they're written.
- **Reason** — rules + ML anomaly score + a language model.
- **Act** — change the firewall, and explain it to a human.

**The key design decision:** the AI reasons, but the *rules* hold the authority to act. The AI advises; it never fires.

> **Say:** "The design is an AI agent — perceive, reason, act. It perceives the logs, reasons using rules plus two kinds of AI, and acts on the firewall. The interesting decision is the boundary: I let the AI do all the thinking, but I don't let it pull the trigger — the rules decide blocks, with hard safety limits. In security, an AI that acts on its own could lock out real users, so keeping the AI advisory is deliberate."

---

### Slide 4 — How it works

```
logs → tailer → parser → detector (rules)  ┐
                        → ML scorer (AI)    ├→ block IP (auto-expires)
                                            → LLM explains it
                        → dashboard (live view + chatbot)
```

- **Rules** catch the obvious attacks.
- **Machine learning** catches the stealthy ones.
- **A language model** explains incidents and answers questions.

> **Say:** "It reads each log line, turns it into structured data, then two brains look at it: fixed rules for the obvious attacks, and a machine-learning model for the subtle ones. When it's sure, it blocks the attacker automatically — and the block expires by itself so a mistake fixes itself. A language model explains each incident."

---

### Slide 5 — The AI, part 1: catching stealthy attacks

- Machine-learning model (Isolation Forest) learns what *normal* looks like.
- Flags behaviour that's unusual — e.g. a *slow* attacker spacing attempts out to dodge the rules.
- Runs live, scores every IP, raises its own alerts.

> **Say:** "The first AI is an anomaly detector. I trained it on normal traffic, so it flags anything that behaves oddly. Its real job is the slow attacker who deliberately goes under the rules' radar."

---

### Slide 6 — The AI, part 2: the assistant

- An LLM writes a plain-English explanation of every incident.
- A chatbot answers questions: *"why was this IP blocked?"*, *"who's the top attacker?"*
- Every explanation says what happened, why it looks malicious (the ML's unusual features), and what was done.
- **Safety:** the language model never decides. Only the ML decides, and only within limits (next slide).

> **Say:** "The language model is the explainer. It gets the facts and the decision, never raw log text, and tells the analyst what happened, why, and what we did about it."

---

### Slide 6b — The AI decides: detect → decide → explain

- **Detect:** Isolation Forest flags *unusual* IPs, including attackers too slow for any rule.
- **Decide:** Random Forest asks "is this unusual thing actually an attack?" and gives P(attack).
- If P(attack) is above the calibrated threshold, the AI blocks for **2 minutes**. Otherwise the alert goes to a **human for review**.
- **Show the difference:** the same real log, run three times: rules only (nothing), ML alerts only (an alert, no action), AI decides (blocked at the 4th attempt).
- **Measured:** attacks blocked rise from 57% to 100%. 9 of 1000 normal users get a 2-minute block; the unsure ones (29%) go to a human.

> **Say:** "Our first version only advised, and we found that advice alone stops nobody. But unusual isn't the same as malicious, because a long admin session is unusual too. So a second model decides, it only acts when it's confident, and its blocks expire after two minutes. When it isn't sure, a human decides."

---

### Slide 7 — Results (the key slide)

| Attack type | Rules catch it? | AI catches it? |
|---|---|---|
| Fast / obvious | ✅ yes | ✅ yes |
| **Slow / stealthy** | ❌ **no** | ✅ **yes** |

**Rules and AI are complementary — together they cover more than either alone.**

> **Say:** "I measured it. On fast attacks the rules are enough. But on a slow attack, the rules catch nothing and the AI catches everything. On a different real attack, the opposite happened. So the honest conclusion isn't 'AI wins' — it's that rules and AI are complementary, and using both is what makes it strong."

---

### Slide 8 — Live demo

*(Switch to the dashboard. Or play the recorded video.)*

1. Normal attack → rule fires, attacker **blocked automatically**, AI explains it.
2. Slow attack → rules stay silent, the **AI raises the alert**.
3. Ask the assistant: *"why was this IP blocked?"* → it answers.

> **Say:** "Let me show it. … Here's a normal brute-force attack — watch, it's detected and the IP is blocked in about a second, and the AI explains why. Now a slow attack — the rules see nothing, but the AI flags it. And I can just ask the assistant why something was blocked."

---

### Slide 9 — Where it's useful in real life

- Protecting internet-facing servers (like a smarter Fail2ban).
- Small teams with no security staff.
- Reducing alert overload in a security operations centre.
- A conversational "AI security analyst" — a hot area in industry right now.

> **Say:** "This is a small version of tools the security industry actually uses. It's useful for anyone running a server without a security team, and the AI-analyst idea — explaining and triaging attacks — is exactly what companies are building today."

---

### Slide 10 — Honest limits & what's next

- It's a working **prototype**, not production: one server, lab-trained ML.
- Next: more training data, many servers, a feedback loop, hardening.
- Longer term: turn it into an installable tool.

> **Say:** "To be honest about scope: it's a working prototype, not a finished product — it watches one server and the model is trained on lab data. But the architecture is the same one real products use. To restate the contribution: it's the honest comparison of rules vs AI, and a safe way to use AI in automated response. Thanks — happy to take questions."

---

## Demo script (exact commands)

**Setup (desktop, before presenting):**
```bash
python victim/dashboard.py --demo   # replay dashboard + chatbot, no VMs (live lab: bash deploy/demo-shots.sh)
```
Open `http://127.0.0.1:8787/` and have it on screen.

**From the attacker (Kali):**
```bash
# 1. Normal attack — rules block it
bash attacker/attack_ssh.sh

# 2. Slow attack — the AI catches what the rules miss
for i in $(seq 1 6); do hydra -l testuser -p wrong$i ssh://192.168.56.10 -t 1; sleep 25; done
```

**On the dashboard:** ask the assistant *"why was 192.168.56.20 blocked?"*

**Tip:** rehearse once beforehand so the AI's explanations are cached — they'll appear instantly during the real run, with no dependence on the internet.

## Likely questions (and short answers)

- **"Is the AI actually making decisions?"** It advises — it scores and explains. Blocking is decided by rules, on purpose, so a wrong AI guess can't lock people out.
- **"How is this different from Fail2ban?"** Fail2ban is the rule-based part only. SentinelAI adds the ML that catches slow attacks and the LLM that explains incidents.
- **"What AI techniques did you use?"** Unsupervised anomaly detection (Isolation Forest) and a large language model for triage and a chatbot, wired together as an agent.
- **"Could someone trick the AI?"** The AI never sees raw attacker text, only structured facts — that blocks prompt-injection — and it can't block anything anyway.
- **"Does it work offline?"** Yes — the model runs locally and explanations are cached, so no internet is needed.
