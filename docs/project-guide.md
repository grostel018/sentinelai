# Skynet Project Guide (repository: `sentinelai`)

*Last updated: 2026-12-09. The product is **Skynet**; the git repository is `sentinelai`. The current main study is the operator classifier that decides, from one SSH session, whether a human, a script, or an AI agent is at the keyboard (a reverse Turing test; see ADR-004 and `docs/operator-results.md`). The earlier attack-detection pipeline (rules plus log-window ML, ADR-003) is the foundation it runs on and is described in full below. Updated at each milestone; see the progress log at the bottom.*

This guide explains what the project is, how the pieces fit together, what each file does, and why certain decisions were made. It is written so you can read it cold, without having followed the code as it was written.

---

## 1. What Skynet is

Skynet is an automated security guard for a server, built in two layers. In the lab, the server is an Ubuntu VM (the **victim**, `192.168.56.10`) and an attacker VM runs Kali Linux (`192.168.56.20`).

The **foundation** (built first) reads the victim's logs as they are written, decides when an IP address is attacking (for example, guessing SSH passwords), blocks that IP at the firewall automatically for a limited time, and adds machine learning and an LLM to help judge and explain incidents.

The **current main study** sits on top. Once someone is logged in over SSH, Skynet watches the session and classifies who is behind it: a human, a plain script, or an AI agent. This is a reverse Turing test, and the point is to block automation while never locking out a real person. The label for each training session comes from the account it logged in with, so it cannot leak into a feature. The three classes, the model scores, and the safety policy are in `docs/operator-results.md` and ADR-004.

The research contribution is the **evaluation and the safety design**: how well the three classes can be told apart, how the response is built so a human is never blocked on the model alone, and how plain rules compare with ML and an LLM. Blocking an IP after repeated failures is a solved problem; the classification, the evaluation, and the safety design are what make this a project. The LLM only explains and answers questions; it never decides or blocks.

## 2. The pipeline

```
 Kali (attacker)            Ubuntu (victim)
 attack scripts  ------>  sshd / nginx write logs
                                   |
                                   v
                       tailer   reads new lines            [done, Week 3]
                                   |
                                   v
                       parser   line -> Event              [done, Week 3]
                                   |
                                   v
                       database stores events              [done]
                                   |
                                   v
                       detector rules + correlation        [done]
                                   |
              +--------------------+--------------------+
              v                                         v
   rules: clear-cut attacks              ML stage 1 DETECT: Isolation Forest flags "unusual"
              |                          ML stage 2 DECIDE: Random Forest gives P(attack)
              v                                         v
   responder  rules block clear-cut attacks; the AI blocks grey-zone attacks
              (P(attack) >= threshold, 120 s only) or sends them to human review
              v
   enforcer (sentinel-nft) firewall block + auto-expiry [done]
              |
              v
   triage     explains: what happened, why (ML reasons), what was done (LLM)
              v
   dashboard  read-only web view of it all              [done]
```

Each stage does one job and hands a clean result to the next. That is why the parser matters: every stage after it works on structured events and never touches raw text. Since 2026-10-24 the AI has three jobs: it **detects** attacks the rules cannot see, **decides** whether an unusual IP is really an attack, and **explains** every decision (see section 6 and ADR-003). The LLM only explains; it never decides.

## 3. One attack, step by step

1. **Attack.** On Kali, `attacker/attack_ssh.sh` runs Hydra, which tries many passwords for the user `testuser`.
2. **Evidence.** For each failed try the victim's SSH server writes two lines to `/var/log/auth.log`:
   ```
   sshd-session[2041]: pam_unix(sshd:auth): authentication failure; ... rhost=192.168.56.20 user=testuser
   sshd-session[2041]: Failed password for testuser from 192.168.56.20 port 34040 ssh2
   ```
3. **Tailer.** `victim/tailer.py` notices new lines and hands over each complete line.
4. **Parser.** `victim/parser.py` turns the second line into:
   ```
   Event(ts=2026-10-03 12:50:59+03:00, source="ssh", event_type="ssh_auth_fail",
         src_ip="192.168.56.20", user="testuser")
   ```
   The first (PAM) line is ignored on purpose; see section 6.
5. **Detector.** After enough failures from one IP in the window, `victim/detector.py` raises an incident (here, `ssh_bruteforce`, mapped to ATT&CK T1110.001).
6. **Responder.** `victim/responder.py` applies the rule policy and, through the root helper `sentinel-nft`, adds the IP to the firewall blocklist with a time limit. The kernel removes it when the time ends.
7. **Explain.** The LLM (`triage.py`) writes a short explanation: what happened, why it looks malicious, and what the system did. For ML alerts it also gets the list of behaviours that were furthest from normal, for example "100% of logins failed (normal: 7%)".

A **slow** attack (one guess every 25 seconds or more) takes a different path. No rule ever fires. The anomaly detector (`ml_detector.py`) notices the IP looks unusual, the classifier estimates P(attack), and if that is high enough the AI blocks the IP for 2 minutes. If not, the alert goes to a human for review.
8. **Dashboard.** `victim/dashboard.py` shows the event, the incident with its explanation, and the blocked IP counting down.

This whole loop was demonstrated live on 2026-10-17: a Hydra run from Kali was blocked about one second after the third failure, and the block expired by itself.

## 4. What each file does

### Attacker side (runs on Kali)
| File | What it does |
|---|---|
| `attacker/attack_ssh.sh` | Hydra SSH brute-force against `testuser` on the victim. |
| `attacker/attack_recon.sh` | GoBuster web recon (guessing paths) against the victim's nginx. |
| `attacker/wordlists/small_passwords.txt`, `small_paths.txt` | The password and path lists those scripts use. Small on purpose, so attacks are quick and repeatable. |

### Victim side (runs on the victim, or on your host for tests)
| File | What it does |
|---|---|
| `victim/tailer.py` | Follows a log file as it grows. Survives log rotation (tracked by inode) and in-place truncation. Only emits complete lines. |
| `victim/events.py` | Defines the `Event` structure shared by the whole pipeline. |
| `victim/parser.py` | `parse_line()` turns an SSH or nginx log line into an `Event`, or returns `None` for lines it does not care about. |
| `victim/detector.py` | The rules. Per-IP time windows for brute force, user enumeration and web recon, plus a correlation rule (recon + brute force from one IP). Pure logic, no side effects. Thresholds live in `config.toml`. |
| `victim/db.py` | SQLite storage for events, incidents and actions. Attacker text is always a query parameter, never spliced into SQL. |
| `victim/responder.py` | The policy. Rules decide clear-cut attacks. The AI decides ML alerts: block for 120 s if P(attack) reaches the calibrated threshold, otherwise "review". Never shortens an existing block. Calls `sentinel-nft`. |
| `victim/sentinel_nft.py` | The **only** privileged part. Installed root-owned; validates the IP, enforces the whitelist and the time limit, calls `nft`. See ADR-002. |
| `victim/reconcile.py` | At startup, repairs any difference between the database and the live firewall (e.g. after a reboot). |
| `victim/triage.py` | LLM explanation of an incident and of the decision made on it. Sees only structured facts (including the decision and the ML's unusual-feature names), never raw log text. Order: cache → model → built-in template, so it works offline. |
| `victim/features.py` | Turns one IP's events into a numeric feature vector. Pure standard library, so it runs anywhere. |
| `victim/synth.py` | Generates reproducible synthetic attack and benign traffic for training and evaluation. |
| `victim/ml.py` | The two-stage ML: Isolation Forest (detect, trained on normal traffic only), Random Forest (decide, P(attack)), and `explain()` (which features were furthest from normal). Needs sklearn; degrades to rules-only where sklearn is absent. |
| `victim/ml_detector.py` | Runs the ML live per IP over two windows: 120 s (all events) and 900 s (SSH logins only, for very slow attacks). Escalates an IP from review to block when its P(attack) rises. |
| `victim/ml_train.py`, `victim/evaluate.py` | Desktop scripts: train both models and calibrate the block threshold on validation data, and produce the rules-vs-ML-vs-fused metrics table (`docs/evaluation.md`). |
| `victim/ai_impact.py` | Desktop script: what the AI changes. Replays test traffic through the live components as rules-only, advisory ML and AI-decides, and writes `docs/ai-impact.md`. |
| `victim/sentinel.py` | The runner that wires tailer → parser → db → detector → responder → triage, live or by replay. |
| `victim/dashboard.py` | Read-only web view (standard library only). Shows events, incidents and blocked IPs. Cannot change anything. |
| `victim/log_watcher.py` | **Week 1 prototype.** Prints labelled lines. Superseded by the pipeline above; kept for reference, to be retired. |
| `victim/firewall_probe.py` | **Week 1 prototype** with iptables. Superseded by `sentinel_nft.py` (nftables). Kept for reference. |

### Test data (`victim/logs/`)
Real captured logs. They are test fixtures now and become labelled datasets for evaluation later.
| File | Contents |
|---|---|
| `ssh-bruteforce-01.log` | The Hydra run: 3 failed passwords and 2 successful logins. |
| `recon-01.log` | The GoBuster run in nginx format: 2 requests with status 200 and 9 with 404. |
| `ssh-invalid-user-01.log` | Two attempts on non-existent users, plus a `sudo` line that must be ignored. |
| `nginx-other-01.log` | Status 405 (POST, DELETE), HEAD, a query string, a malformed request (400), a quoted User-Agent. |
| `benign-01.log` | **Contaminated.** Meant as normal activity, but 44 of its 50 lines overlap the brute-force log. |
| `benign-02.log` | **Contaminated.** Holds one invalid-user attempt and four human password typos (user `saitama`). Useful as a false-positive case, not as a clean baseline. |
| `benign-03.log` | **The clean baseline.** 167 lines, 21 successful key-based logins, no failures. Mostly rapid automated logins, so it covers "no failures", not idle human behaviour. |

### Tests (`victim/tests/`)
| File | Checks |
|---|---|
| `test_tailer.py` | Reading from the end or the start, partial lines, truncation, rename rotation. Rotation tests need Linux. |
| `test_parser_ssh.py` | SSH events, fields, the ignored PAM line, the `sudo` false positive, IP spoofing, garbage input. |
| `test_parser_nginx.py` | Status 200, 404 and 405, HEAD, query strings, malformed requests, escaped quotes, invalid dates and IPs. |
| `test_pipeline.py` | End to end: saved logs and a growing file with split lines, replayed through tailer + parser. This is the Week 3 exit test. |
| `test_detector.py`, `test_db.py`, `test_responder.py`, `test_reconcile.py` | The rules on real logs and at their boundaries; storage incl. SQL-injection safety; block decisions; startup repair. |
| `test_sentinel.py`, `test_triage.py`, `test_dashboard.py` | The full runner; LLM safety (injected text never reaches the model) and offline fallback; the read-only web view. |
| `test_features.py`, `test_ml.py` | Feature extraction and synthetic data; model training and scoring (skipped where sklearn is absent, e.g. the victim). |

Run them all: `python -m unittest discover -s victim/tests`. The suite runs green (`OK`), with the sklearn-dependent tests skipped where sklearn is absent (for example on the victim) and one expected failure.

### Documents (`docs/`)
| File | What it is |
|---|---|
| `project-guide.md` | This guide. |
| `lab-notebook.md` | Dated record of what was done. Source material for the final report. |
| `adr/ADR-001-event-schema.md` | Decision record: why `Event` looks the way it does. |
| `adr/ADR-002-enforcement.md` | Decision record: how the firewall is changed safely (the `sentinel-nft` helper). |
| `evaluation.md` | The rules-vs-ML-vs-fused metrics table, regenerated by `evaluate.py`. |
| `week1-report.md`, `week3-brief.md` | Week 1 daily report; Week 3 plan. |
| `Project planning documents checklist.md` | The planning checklist. The two `.docx` plans are kept local and are not in git. |

## 5. Plan and status

| Week | Goal | Status |
|---|---|---|
The original plan was 12 weeks. To reach a working prototype for a presentation in ~2 weeks, Weeks 4–8 were compressed and done together on 2026-10-17.

| Week | Goal | Status |
|---|---|---|
| 1 | Lab: VMs, network, victim services, first logs | Done |
| 2 | Attack scripts, `tailer.py`, `db.py` | Done |
| 3 | Parser, with real-log tests and an end-to-end replay | Done |
| 4 | Rule detector, correlation, ATT&CK mapping | **Done** |
| 5 | Enforcer + policy. **Gate A:** auto-block that expires | **Done** (verified live) |
| 6 | Startup reconciliation (database ↔ firewall) | **Done** |
| 7 | Dashboard. **MVP checkpoint** | **Done** |
| 8 | ML anomaly detector + evaluation | **Done**; since 2026-10-24 the ML also decides (ADR-003) |
| 9 | LLM triage (the read-only chatbot is not built) | **Done** (triage; chatbot optional) |
| 10 | Policy fusion, evaluation table | **Done** (fusion = rules OR ml; feedback loop not built) |
| 11 | Packaging, CI, full test run | Partly (deploy scripts exist; no CI yet) |
| 12 | Report, demo rehearsal, buffer | Pending |

Not built (optional / after the prototype): the read-only chatbot, the feedback-labelling loop, CI on every push, and running the enforcer as a socket daemon instead of the sudoers helper.

## 6. Design decisions worth knowing

- **Only `Failed password` counts as a failed login.** Each failed attempt also writes a PAM `authentication failure` line. Counting both would double every attempt and trigger the detector too early.
- **A non-existent user produces two events**, `ssh_invalid_user` and `ssh_auth_fail`. The detector must apply its failure threshold to `ssh_auth_fail` only.
- **Usernames cannot spoof the source IP.** The username is attacker-controlled text. The parser takes the *last* "from <ip>" in the line, which is the one the server wrote, so a username like `a from 6.6.6.6 port 1` cannot blame the wrong IP.
- **Timestamps keep their timezone** (`+03:00`), so time-window arithmetic stays correct.
- **The parser never crashes on bad input.** Unrecognised lines return `None`.
- **Web requests with a broken request line still become events** (method and path are `None`), because the IP and status are still a useful signal.
- **Log format.** The victim uses journald-style ISO8601 timestamps and the process name `sshd-session`, not classic syslog. The parser reads `/var/log/auth.log`; `journalctl` output has a different timestamp format and is not supported.
- **"Unusual" is not "malicious" (ADR-003).** The anomaly detector flagged most long, normal admin sessions too. So the AI does not block on the anomaly score. A second model trained on labelled examples (Random Forest) decides, and its block threshold is set on separate validation traffic so that no normal user in it would have been blocked.
- **AI blocks are short (120 s) and a later block never shortens an earlier one.** A wrong AI block costs a real user two minutes and then heals itself. Re-blocking an IP resets the firewall timer, so the responder skips any block that would end sooner than the one already in place.
- **Train on what the live system sees.** The live detector looks at a 900 s window of SSH logins, so the model is trained on that view of normal traffic too. Without it, every long admin session looked like an attack.
- **The database file stays out of git.** `*.db` is in `.gitignore`. The schema (`db.py`) and the labelled log fixtures are what get committed.

## 7. Running things

Tests (Windows or Linux; two rotation tests skip on Windows, the ML tests skip without sklearn):
```
python -m unittest discover -s victim/tests -v
```
One-time firewall helper install on the victim (needs sudo; see ADR-002):
```
sudo bash deploy/install-enforcer.sh
```
Run the whole thing live on the victim, then open the dashboard at `http://127.0.0.1:8787/`:
```
bash deploy/sentinelctl.sh start-all      # start pipeline + dashboard
bash deploy/sentinelctl.sh stop           # stop both
```
Replay saved logs anywhere (no VM, nothing is blocked):
```
python3 victim/sentinel.py --no-llm --replay victim/logs/ssh-bruteforce-01.log
```
Train the ML model and produce the evaluation table and the AI-impact report (desktop, needs sklearn):
```
python3 victim/ml_train.py && python3 victim/evaluate.py && python3 victim/ai_impact.py
```
Show the difference live, on the same log: rules only, ML that alerts but never blocks, then the full system:
```
python3 victim/sentinel.py --no-llm --no-ml --replay victim/logs/slow-bruteforce-demo.log
python3 victim/sentinel.py --no-llm --no-ai-decisions --replay victim/logs/slow-bruteforce-demo.log
python3 victim/sentinel.py --no-llm --replay victim/logs/slow-bruteforce-demo.log
```
Run the attack (on Kali): `bash attacker/attack_ssh.sh`. Deploy code to the victim and test it there: `bash deploy/deploy-victim.sh` (ships to `~/sentinelai` on the victim, compares SHA-256 checksums, runs the victim tests).

The VMs have no internet by default. To pull from GitHub on a VM, toggle its NAT adapter on (`sudo ip link set <iface> up`), pull, and toggle it off.

## 8. Known issues and open items

1. **Supervisor questions (only the owner can answer, overdue):** Q1, the department's rules; Q6, whether the required AI is satisfied. The AI is built (ML scorer + LLM triage), so Q6 is now about acceptance, not feasibility.
2. **The ML result is honest, and the stealth case is now proven (see `docs/evaluation.md`).** Three scenarios: on normal bursts rules alone are near-perfect; on **synthetic slow brute force rules recall drops to 0.00 while ML holds at 1.00** — the case for ML; and on a **real** captured slow enumeration (22 s apart) the rules caught it and ML did not, because that spacing still fit the enumeration rule. The honest conclusion is that rules and ML are **complementary** (rules strong on short bursts/enumeration, ML strong on slow failed-password guessing), so running both and fusing them covers both. That is the argument for the report.
3. **Live ML needs sklearn on whatever runs the pipeline.** The victim is Python 3.14 with no sklearn, so live scoring is currently off there; the ML deliverable is the training + evaluation on the desktop. Installing sklearn on the victim (if 3.14 wheels exist) would turn live scoring on.
4. **Kali's SSH session hangs** after login (host-only quirk), so attacks are run by hand on the Kali console. It does not affect the demo.
5. **VM stability / scratch dir:** host virtualization (Hyper-V/VBS) under VirtualBox is the suspected cause of earlier crashes; nothing changed as the victim is stable. `~/sentinelai` on the victim is the only deployed copy (written by `deploy/deploy-victim.sh`, see its `DEPLOYED.txt`).
6. **Laptop not yet tested.** The demo laptop (Acer Swift SF314-511, integrated graphics) has not run both VMs plus the dashboard yet. Do this before relying on it.

## 9. Glossary

- **Log rotation:** Linux periodically renames a big log and starts a fresh one. A reader must notice, or it silently stops seeing new lines.
- **Inode:** the identity of a file on disk. A renamed file keeps its inode, a new file at the same path gets a different one; that is how the tailer detects rotation.
- **Event:** one structured fact extracted from one log line (when, what kind, which IP, which user).
- **Fixture:** a saved real input used by a test.
- **Unit test:** a small program that checks one behaviour, so a later change that breaks it is caught immediately.
- **ADR:** architecture decision record, a short note on what was decided and why.
- **Brute force:** trying many passwords until one works.
- **Recon:** probing a target (for example guessing web paths) to find weaknesses, often before an attack.
- **False positive:** the detector flags something harmless, for example a person mistyping a password.
- **TTL:** how long a block lasts before it expires.
- **ATT&CK:** a public catalogue of attacker techniques, used to label incidents.
- **Isolation Forest:** an anomaly-detection model that learns what normal looks like and flags the unusual.
- **Advisory:** a signal that is shown and recorded but is not allowed to trigger an action. Now only the LLM's output is advisory. Run with `--no-ai-decisions` to make the ML advisory again.
- **Random Forest:** a supervised model (it learns from labelled examples) made of many decision trees that vote. Here it gives P(attack), the probability that an IP is attacking.
- **Calibration / threshold:** the P(attack) value above which the AI blocks. It is chosen on validation data the model never trained on.
- **Review:** the AI's "I'm not sure" outcome. The alert is shown to a human and nothing is blocked.

## 10. Progress log

| Date | Milestone |
|---|---|
| 2026-10-03 | Week 1 complete: lab, victim services, attack scripts, labelled logs, first prototypes, GitHub repo. Repo reorganised into `attacker/` and `victim/`. |
| 2026-10-10 | Week 3 complete: `tailer.py`, `events.py`, `parser.py` (SSH and nginx), ADR-001, 34 tests passing on Windows and the victim VM. Found that both benign samples are contaminated. |
| 2026-10-17 | Weeks 4–8 compressed into one session for the ~2-week prototype deadline. Detector, SQLite storage, `sentinel-nft` enforcer (ADR-002), responder, startup reconciliation, runner, read-only dashboard, advisory LLM triage, and ML scorer + evaluation. **Gate A verified live:** Hydra from Kali auto-blocked in ~1 s, block self-expired. 138 tests passing. |
| 2026-10-17 | Stealth evaluation added (3 scenarios in `docs/evaluation.md`), incl. a real captured slow run. Finding: rules and ML are complementary — ML recovers slow brute force that rules miss (recall 0.00 → 1.00). Demo decision: record it from the desktop as a video rather than run live on the laptop. Longer-term idea noted: an installable attack-catching tool (separate project, to brainstorm after the presentation). 140 tests. |
| 2026-10-24 | **The AI now decides, not just advises (ADR-003).** Detect → decide → explain: Isolation Forest detects (new 900 s window catches very slow attacks live), Random Forest decides P(attack) with a threshold calibrated on validation data, short 120 s AI blocks or human review, and explanations that name the unusual behaviour and say what was done. New `ai_impact.py` measures rules-only vs advisory vs AI-decides (`docs/ai-impact.md`). Dashboard shows who decided and why. Fixed a later short block shortening an earlier long one. Result on a seeded synthetic test (later labelled synthetic and dropped as a headline, because its attack generators match the rules; see `docs/ai-impact.md`): the AI layer blocked more of the slow attacks than the rules alone, a small number of normal users got a 2-minute block, and the real human-typo log went to review. Lesson: "typo streak" normal users train the decider only; training the detector on them blinded it to slow brute force. 194 tests. |
| 2026-10-10 | Week 3 follow-ups: clean baseline `benign-03.log` captured, `.gitattributes` added, port 80 confirmed free of conflict, VM stability assessed. |
| 2026-12-09 | **Blocks 7–8 done: the dashboard, the benchmark, and a block that actually ends the attack.** The dashboard now shows what Skynet saw and why, and a chatbot answers "why was this blocked?" in plain words. Two new findings, both measured live from Kali, not claimed: (1) a 2-minute block used to only *pause* an attacker's open connection — it came back when the block expired — so Skynet now also closes the connection; the AI agents we tested either died on the spot or had to keep reconnecting (and were blocked again each time). (2) We ran our own attacks twice, once against the standard tool **fail2ban** and once against Skynet. fail2ban catches a fast password-guessing burst but is blind to an attacker who already has the right password (a stolen-credential bot or an AI agent); Skynet catches those by how they behave. Neither tool ever blocked a real person typing. We also installed fail2ban, snapshotted both machines in a known-good state, and rehearsed the demo from a cold start. Still to do by hand: record the demo video and test the dashboard on the demo laptop. |
| 2026-12-09 | **Block 9: the operator classifier (the current main study).** Skynet now classifies a logged-in SSH session as human, script, or AI agent. On lab data the deployed model (gaussian Naive Bayes) reaches a macro F1 of 0.952, and in the replay of the live two-key policy it blocked none of the nine real typed human sessions while still blocking most of the automation. Held-out AI frameworks and two external human datasets the model never trained on landed mostly on the right side. See `docs/operator-results.md` and ADR-004. |
| 2026-12-09 | **Block 10: docs refresh for the report and defense.** Added a root `README.md` and `LICENSE`, a `docs/README.md` index with the process files moved under `docs/dev/`, a numbers pack (`docs/numbers-pack.md`) that maps every headline number to its source file and command, `THIRD_PARTY.md` for the external datasets, and ADR-004. Rebuilt `defense-prep.md` and `presentation.md` on the 3-class results, reduced `report.md` to a section skeleton the student fills in, and labelled the old synthetic AI-impact study as synthetic. The product is named Skynet throughout; the repository stays `sentinelai`. |

## 11. Course submission requirements (MANDATORY)

This is a graded AI-course project. The official requirements and a tracked mandatory checklist live in **`docs/course-requirements.md`** — report sections, the 20–30 paper literature review, the required metrics (Accuracy/Precision/Recall/F1/ROC-AUC), dataset statistics, and the Turnitin AI-detection ≤ 40% constraint (the report prose must be the student's own words). See that file before the submission.
