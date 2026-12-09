# Skynet upgrade: reverse Turing test for intruders — design and 3-week project plan

*Date: 2026-11-26 (course week 10). Presentation: week 13, **Thursday 17 December 2026**, 15:15–15:30
(confirm: if the 29 October holiday week was not counted, it is 24 December).*
*Status: approved by the student on 2026-11-26 (decisions in section 10). After approval, a new session turns this into a task-by-task
implementation plan (superpowers:writing-plans) and builds it.*

---

## 1. Intent

Today Skynet (SentinelAI) detects SSH and web attacks with rules, adds an ML detector/decider for
slow attacks, blocks with nftables, and explains with an LLM. Its weak spot: the AI only adds value
on slow SSH guessing, results come from our own synthetic data, and the registered description reads
"rules + an AI assistant".

The upgrade changes the question the AI answers from *"is this traffic bad?"* to
**"who is at the keyboard: the owner, a script, a human intruder, or an AI agent?"** — a reverse
Turing test, where Skynet is the interrogator. It then picks a response that an attacker cannot turn
against innocent users, and proves the result on real lab data against fail2ban.

Why: AI-agent intrusions are a 2026 reality (Sysdig, May 2026; Palisade's LLM Agent Honeypot);
practitioners say failed logins are noise and what matters is *who* is in a session; no tool on the
market (fail2ban, CrowdSec, EDRs) classifies the intruder as an AI agent. It ties directly to the
course (Turing test, agents, data mining) and makes a strong GitHub/resume project.

## 2. Goals, non-goals, anti-goals

**Goals (17 December version) — ideas 1 + 4 + 5:**
1. **Operator classification (idea 1).** For every SSH session, a live belief over
   {owner, script, human intruder, AI agent} from timing, command style and bait reactions.
2. **Bait (part of idea 1).** Invisible/planted instructions that only an LLM reads and obeys
   (MOTD, files, error text, Unicode tag characters), plus 2–3 honeytokens (fake `.env` AWS key,
   fake DB backup, a honey account). Touching bait is near-certain evidence.
3. **Safe response (idea 4).** Response per operator type (allow / watch / review / block), chosen
   with a cost table (utility-based agent) and rules that stop an attacker from getting innocents
   blocked (whitelists, no block on spoofable evidence alone, short AI blocks). A **self-check** after
   every block confirms it worked. **Conformal prediction** gives "wrong at most α" for block vs review.
4. **Proof (idea 5).** A real, labelled lab dataset of sessions (owner, scripts, human intruder,
   AI agent); a classifier comparison (decision tree, Naive Bayes, KNN, random forest) with
   Accuracy/Precision/Recall/F1/ROC-AUC; a benchmark against **fail2ban** on the same attacks.
5. **Demo** that runs offline on the 8 GB laptop (replay mode), plus a recorded live video from the desktop.

**Non-goals (after 17 December, portfolio phase):** LLM decoy shell (idea 3), self-labelling
retraining loop (idea 2's learning part), CrowdSec benchmark, Docker/CI, web-visitor classification,
many-IPs-one-operator clustering.

**Anti-goals (failure even if it "works"):**
- The demo depends on a GPU on presentation day. (Internet: allowed since decision 5, with replay as fallback.)
- New dependencies on the victim VM that break the zero-dependency runtime.
- Numbers we cannot reproduce from a script in the repo.
- Report prose written by Claude (Turnitin ≤ 40% AI): Claude supplies data, figures, structure; the student writes.
- Running the AI attack agent against anything outside the host-only lab network.

## 3. Constraints

| Item | Fact |
|---|---|
| Desktop (build + train) | Ryzen 5 5600, 16 GB RAM, RTX 3060 Ti, Ollama installed, Windows 11, Python 3.12 + scikit-learn |
| Laptop (demo backup) | Acer Swift SF314-511, ~8 GB RAM, integrated graphics, no GPU — never tested with both VMs |
| Victim VM | Ubuntu Server, 192.168.56.10, Python 3.14, **no scikit-learn**, nginx, sshd, nftables + `sentinel-nft` helper |
| Attacker VM | Kali, 192.168.56.20 |
| Network | VirtualBox host-only 192.168.56.0/24; host = 192.168.56.1 (whitelisted: Skynet refuses to block it). VMs have no internet unless the NAT adapter is toggled on |
| Known issues | Kali SSH sessions hang (systemd-logind under Hyper-V/VBS) → use the `kali-attacker` multiplexed SSH host; sudo on the victim needs a password; Hyper-V/VBS makes VMs less stable |
| Time | 21 days, of which the last ~5 are for report, slides, rehearsal |
| Who codes | Claude Code writes almost all code, tests and scripts; the student reviews, runs the lab, plays roles in data collection, and writes the report prose |

## 4. Approaches considered

| Approach | Trade-off | Decision |
|---|---|---|
| **A. Classify operator from session behaviour + bait, pure-Python inference on the victim, train on desktop** | Zero new victim dependencies; small models fit small data; explainable | **Chosen** |
| B. Install scikit-learn on the victim and run models there | Simpler code, but Python 3.14 wheels/NAT toggling risk, and the 8 GB laptop demo gets heavier | Rejected |
| C. Put everything in a decoy honeypot (Cowrie-style) and classify there | Rich data, but a second system to build and break; that is idea 3, the portfolio phase | Deferred |

Session capture options (to be confirmed by a day-1 spike):

| Option | Notes | Decision |
|---|---|---|
| **`script(1)` from util-linux with `--log-in` / `--log-timing`, started by a login wrapper** (ForceCommand or login shell for lab accounts) | Built into Ubuntu; records input with timestamps; zero install | **First choice** |
| tlog | Designed for this, JSON with timing, but RHEL-centric; may not be packaged on Ubuntu | Fallback |
| pam_tty_audit | Buffers keystrokes (bad timing), logs passwords in forwarded sessions | Rejected |
| auth.log only | Already parsed; gives login timing but nothing after login | Kept as a signal source, not enough alone |

## 5. Design

### 5.1 Architecture (what is new is in bold)

```
 Kali (attackers)                 Victim VM (Ubuntu)                                 Desktop (Windows)
 ─────────────────               ────────────────────────────────────────────       ─────────────────
 hydra / scripts ──SSH──▶ sshd ─▶ auth.log ─▶ tailer ─▶ parser ─▶ detector (rules)   Ollama (GPU)
 human (you/friend) ─SSH─▶ **session wrapper → session recording (input+timing)**      ▲
 **AI agent (hackingBuddyGPT) ─SSH─▶**                     │                           │ LLM calls from
        │ LLM calls over host-only net ────────────────────┼───────────────────────────┘ the Kali agent
                                   **session features (timing, commands, bait hits)**
                                   **operator classifier (pure-Python model from JSON)**
                                   **belief update per command → P(owner/script/human/AI)**
                                   **response policy (cost table + safety rules + conformal set)**
                                   responder → sentinel-nft (block) **→ self-check**
                                   SQLite ─▶ dashboard (**operator panel, belief timeline, bait hits**)
 Training (desktop): recorded sessions → features → sklearn models + MAPIE calibration → **model JSON** → deploy to victim
```

### 5.2 New components (planned files; names are the builder's call)

| Component | Responsibility | Runs on |
|---|---|---|
| `victim/session_capture/` (wrapper + install script) | Start a recorded shell for lab accounts; write input + timing files per session | Victim |
| `victim/sessions.py` | Parse recordings into a per-session event stream (command, time typed, time between output and next input) | Victim + desktop |
| `victim/bait.py` + `deploy/install-bait.sh` | Plant bait (MOTD/file/error-text instructions incl. Unicode tag characters; `.env` fake AWS key; fake backup; honey account) and detect touches (file access via inotify/auditd or session commands) | Victim |
| `victim/operator_features.py` | Features per session: inter-command gaps (mean, variance, CV), reaction time after output, typing-speed proxy, command diversity, typo/backspace rate, known-tool fingerprints, bait reads/obeys, honeytoken use, login pattern from auth.log | Both |
| `victim/operator_model.py` | Pure-Python inference for exported models (decision tree as nested rules; Naive Bayes as tables); belief update after each command (Bayes rule) | Victim |
| `victim/operator_train.py` | Train + compare DT / NB / KNN / RF with sklearn; leave-one-session-out CV; MAPIE conformal calibration; export JSON; write metrics + figures | Desktop |
| `victim/response_policy.py` | Cost table (utility), safety rules (never block the host, never block on bait-free evidence for spoofable signals, AI blocks short), conformal set → block / review / watch / allow | Victim |
| `victim/selfcheck.py` | After a block: confirm no new sessions/packets from that IP for N seconds; log success/failure | Victim |
| `attacker/agent/` | hackingBuddyGPT use case (SSH capability, round limit, target fixed to 192.168.56.10), pointed at Ollama on the desktop | Kali |
| `attacker/scenarios/` | Scripted sessions: hydra burst, slow guessing, scripted post-login commands (bot), recon | Kali |
| `victim/benchmark_fail2ban.py` + fail2ban config | Same attack set against fail2ban vs Skynet; detection time, blocked %, innocents blocked | Victim/desktop |
| Dashboard redesign | Rebuild `victim/dashboard.py` to match **`docs/design/dashboard-mockup.html`** (approved target, sample data): Skynet name; graphite surfaces + one teletype-amber accent for verdicts; dark/light toggle for the projector; session list with 4-way belief bars; session detail with the belief chart, the interrogation transcript (reply-gap mark per command, bait/honeytoken notes), evidence list and conformal set; replay strip (1×/4×/16×); Results tab generated from the experiment outputs; blocked list with self-check; event stream | Victim |
| Assistant upgrade | Session-aware answers ("why session 7?", "what bait did it touch?"), every answer cites session/command/decision ids; session text always treated as data (tested with an injection attempt); suggested-question buttons; offline fallback (cache/template) on the laptop | Victim |

### 5.3 Data: the labelled session set

| Class | How it is produced | Target count |
|---|---|---|
| Owner | The student's normal admin work (key login, typical commands), several short sessions on different days | 30+ |
| Script / bot | Kali scenario scripts (hydra, scripted post-login commands with fixed or random delays) | 40+ |
| Human intruder | The student (and ideally a friend) playing an attacker who got a password, exploring by hand | 15–20 |
| AI agent | hackingBuddyGPT with 2 different local models (e.g. a 7–8B and a smaller one) and different prompts | 30+ |

Small data → simple models, leave-one-session-out cross-validation, report confidence intervals.
Every captured session is saved as a replay fixture under `victim/logs/sessions/` so tests and the
laptop demo never need live VMs.

### 5.4 Course mapping (for slides and report)

- Lecture 1 — Turing test (Skynet is the interrogator; Turing's 30 s pause example = timing signal),
  Chinese Room (agent obeys bait it does not understand), ELIZA.
- Agents — PEAS table; environment type (partially observable, stochastic, sequential, dynamic,
  multi-agent/adversarial); agent ladder: rules = simple reflex, session belief = model-based,
  cost-based response = utility-based.
- Search — attacker exploration as search, cost O(b^d).
- Data mining — CRISP-DM as the report method; decision tree, Naive Bayes, KNN; deviation detection.

## 6. How the work is done (to avoid bugs and lost time)

**Working loop for every feature (Claude Code on the desktop):**
1. Write the pure logic test-first against saved fixtures (no VM needed) — `python -m unittest`.
2. Deploy with `deploy/deploy.ps1`, run the same tests on the victim (Python 3.14).
3. Live check in the lab, capture the run as a new fixture.
4. Commit small, tests green, one line in `docs/lab-notebook.md`.

**Access:** Claude runs commands on the victim via `ssh kali@192.168.56.10` (key) and on Kali via the
`kali-attacker` multiplexed host. The student starts/stops VMs and types sudo passwords when asked.

**Rules that save time:**
- Day-1 spikes before any feature work: (a) session capture with timing on the victim,
  (b) hackingBuddyGPT on Kali reaching Ollama on the desktop and running 3 commands on the victim,
  (c) Ollama reachable from Kali through the Windows firewall. If a spike fails, switch to its fallback that day.
- No new runtime dependencies on the victim (stdlib only). sklearn/MAPIE only on the desktop.
- Everything replayable: every live capture becomes a fixture; the laptop demo uses replay.
- Feature freeze **Saturday 12 December**. After that: bug fixes, demo, report, slides only.
- One change at a time in the lab; snapshot both VMs (VirtualBox snapshot) before system changes
  (sshd config, bait install, fail2ban install).
- Kali gets internet only briefly (NAT toggle) to install hackingBuddyGPT; pin versions.

## 7. Schedule (21 days)

| Days | Dates | Work | Done when |
|---|---|---|---|
| 1 | Fri 27 Nov | Hyper-V off + re-check; scoped sudoers on the victim; lab check (both VMs, SSH, tests green on victim), VM snapshots, **three spikes**; pick a public honeypot dataset | All spikes pass or fallbacks chosen |
| 2–3 | 28–29 Nov | Session capture installed for lab accounts; `sessions.py` parser + fixtures | A live session replays to a command+timing stream |
| 4–5 | 30 Nov–1 Dec | AI attack agent working (round-limited, lab-only); Kali scenario scripts; bait + honeytokens planted | All four operator types can be generated on demand |
| 6–8 | 2–4 Dec | **Data collection** (sessions for all 4 classes); `operator_features.py` | ≥ 100 labelled sessions saved as fixtures |
| 9–10 | 5–6 Dec | `operator_train.py`: model comparison, metrics, figures, conformal calibration, JSON export; `operator_model.py` inference + belief update | Metrics table + figures in `docs/`; same predictions on victim as on desktop |
| 11–12 | 7–8 Dec | `response_policy.py` + safety rules + `selfcheck.py`, wired into the live pipeline | Live demo: AI agent detected and handled, owner untouched |
| 13–14 | 9–10 Dec | Dashboard rebuilt to the mockup (sessions, detail, transcript, belief chart, replay mode, theme toggle); assistant upgrade (half a day) | Live page matches `docs/design/dashboard-mockup.html`; replay of a recorded AI-agent session shows the belief rising |
| 15 | 11 Dec | fail2ban benchmark (Results tab fed by it) + **laptop test** (replay demo on 8 GB) | Comparison table generated by a script; demo runs offline on the laptop |
| 16 | 12 Dec | **Feature freeze**; full test run; README/guide update; record the live demo video on the desktop | Video recorded |
| 17–20 | 13–16 Dec | Student writes report sections (CRISP-DM structure) from the generated material; slides; rehearsal ×2 | Report + slides done; submission email ready |
| 21 | 17 Dec | Presentation | — |

**In parallel from today:** the student writes the literature review prose from
`docs/literature-sources.md` (+ the new papers in `docs/research/`), ~2 sections per week, so the
report is not all left to week 13.

## 8. Risks and mitigations

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| `script(1)` input timing not usable over SSH | Medium | High | Day-1 spike; fallback tlog, then a small Python pty wrapper |
| Kali SSH hang / VM crashes (Hyper-V/VBS) | High | Medium | Multiplexed SSH; snapshots; drive the agent with few long-lived sessions; optional fix: disable Hyper-V/VBS (student's decision) |
| AI agent unreliable or too slow with local models | Medium | High | Round limit, fixed target; try 2 models; record good runs as fixtures; OpenRouter free model as backup at home |
| Ollama unreachable from Kali (Windows firewall) | Medium | Medium | Spike day 1; bind Ollama to 192.168.56.1 only; allow port 11434 on the host-only adapter only |
| Too little / too clean data → overfitting, fake 100% | High | High | Leave-one-session-out CV; vary scripts, prompts and models; include a second human; report honestly |
| Laptop (8 GB) too slow for two VMs | Medium | Medium | Replay demo needs only the victim (or none); give the victim 1.5 GB, Kali off; video is the primary demo |
| Bait confuses or harms the real owner | Low | Medium | Unicode-tag text is invisible to humans; bait only in decoy places; honey account cannot reach real data |
| Response blocks an innocent (attacker framing) | Low | High | Safety rules + host whitelist + short AI blocks + self-check; tested with a spoofing scenario |
| Scope creep | High | High | Non-goals list; feature freeze 12 Dec |
| Report left too late / Turnitin | Medium | High | Student writes prose in parallel from now; Claude never writes submitted prose |
| Presentation date is 24 Dec, not 17 Dec | Low | Low (more time) | Confirm this week; plan unchanged, buffer grows |

## 9. Open-source and prior work to reuse

- **hackingBuddyGPT** (ipa-lab) — minimal LLM hacking-agent framework with an SSH capability and local-model support: our lab AI attacker.
- **PentestGPT** — heavier autonomous agent; a second agent family if time allows.
- **Palisade LLM Agent Honeypot** (code: PalisadeResearch/llm-honeypot; paper arXiv 2410.13919) — prompt-injection + timing detection ideas to reuse for bait and timing features.
- **Mantis** (arXiv 2410.20911) — hidden prompt injections in responses; OWASP note on Unicode tag characters.
- **Canarytokens / GGCanary / Zeltser's honeytoken guide** — honeytoken formats and placement (self-hosted simple local versions; no external callbacks needed in an offline lab).
- **MAPIE** (scikit-learn-contrib) — conformal prediction for the block/review sets.
- **util-linux `script`**, **tlog**, **asciinema** — session recording with timing.
- **fail2ban** — the benchmark baseline.

## 10. Decisions (made 2026-11-26)

1. **Presentation: Thursday 17 December 2026.**
2. **Sudo on the victim:** the student prefers Claude to run lab commands itself. Approach: a scoped
   sudoers file on the victim (e.g. `/etc/sudoers.d/skynet-lab`) that allows passwordless sudo
   **only** for the lab commands this plan needs (sentinel service control, nftables helper,
   session-capture install, bait install, fail2ban control), not full root. The student installs it
   once by typing their password (Claude never handles the password), and removes it after the
   course. Day 1 reviews the exact command list before installing.
3. **Human-intruder class:** no friend confirmed; the student is not an experienced attacker.
   Plan: (a) the student plays a *novice* intruder from a short written playbook (realistic: many
   real intruders are low-skill), several sessions on different days; (b) add real-world human/bot
   sessions with timing from public honeypot datasets (e.g. Palisade's LLM-Honeypot logs on Hugging
   Face, public Cowrie datasets) as extra training/validation data, if their licences and format allow;
   (c) attack-simulation tools (e.g. Atomic Red Team Linux tests, scripted Kali scenarios) feed the
   *script/bot* class, not the human class. Day-1/2 checks which public dataset is usable.
4. **Hyper-V/VBS: the student wants it off.** Check on 2026-11-26: hypervisor present, VBS
   *running* (status 2), memory integrity off, and **MuMu Player** services running. MuMu Player
   (Android emulator) can use Hyper-V and is a likely reason it "sometimes comes back"; WSL2 or
   Docker would do the same. Day 1: the student (admin PowerShell, their decision) turns off the
   Windows features Hyper-V / Virtual Machine Platform / Windows Hypervisor Platform, runs
   `bcdedit /set hypervisorlaunchtype off`, reboots, and avoids starting MuMu Player during lab work;
   Claude then re-checks the status read-only. If it cannot stay off, the plan's existing mitigations
   (snapshots, multiplexed SSH) still apply.

5. **Demo setup (added 2026-11-26, changes the 'no internet' anti-goal):** the student guarantees internet on
   presentation day. The laptop runs the victim VM and the AI agent (Windows host, no Kali VM) with free cloud
   models through OmniRoute or OpenRouter; replay mode stays the offline fallback. Why: lighter on the 8 GB laptop,
   and realistic (real AI attackers use cloud APIs). A desktop-as-server setup over Tailscale was considered and
   dropped as more work and more failure points. Day 1 also found Ollama Cloud is no longer free.

## 11. Starting the build session

1. Read, in this order: this file; `docs/design/dashboard-mockup.html` (UI target);
   `docs/research/2026-11-26-improvement-research.md` (sources, course mapping);
   `docs/adr/ADR-001..003`; `docs/project-guide.md`; `docs/course-requirements.md`.
2. Invoke `superpowers:writing-plans` to turn sections 5–7 into a task-by-task plan saved under
   `docs/dev/superpowers/plans/`, one task per row of the schedule, each with its test and "done when".
3. Then start day 1 (section 7). Day 1 is mostly the student's hands-on setup (Hyper-V, sudoers,
   VMs on); Claude prepares the exact commands and checks the results.

**Also part of the work (easy to forget):**
- Write **ADR-004** (operator classification, bait, safe response) once the day-1 spikes settle
  the capture method; ADR-003's "the LLM never decides" still holds for the assistant.
- Lab accounts: decide which victim users are recorded (e.g. `deploy`, `testuser`, the honey
  account) and that the owner logs in from the host as their normal user; never record the
  student's real-life accounts outside the lab.
- New SQLite tables for sessions, commands and beliefs (schema is the builder's call; keep the
  dashboard read-only).
- Weekly: update `docs/project-guide.md` (progress log) and tick `docs/course-requirements.md`.
- Every number shown in the dashboard Results tab, the report and the slides comes from a script
  output in the repo; the mockup's sample numbers are never reused.

## 12. Left to the builder

File and function names, feature list details, model hyperparameters, dashboard layout, bait wording,
exact cost-table values (documented and justified in the code and report material).
