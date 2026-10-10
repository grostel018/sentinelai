# SentinelAI Project Guide

*Last updated: 2026-10-10, end of Week 3 (with follow-ups). Updated at the end of every week; see the progress log at the bottom.*

This guide explains what the project is, how the pieces fit together, what each file does, and why certain decisions were made. It is written so you can read it cold, without having followed the code as it was written.

---

## 1. What SentinelAI is

SentinelAI is an automated security guard for a server. In the lab, the server is an Ubuntu VM (the **victim**, `192.168.56.10`) and an attacker VM runs Kali Linux (`192.168.56.20`). SentinelAI:

1. reads the victim's logs as they are written,
2. decides when an IP address is attacking (for example, guessing SSH passwords),
3. blocks that IP at the firewall automatically, for a limited time,
4. later adds machine learning and an LLM to help judge and explain incidents.

The research contribution is the **evaluation**: how well do plain rules perform compared with ML, an LLM, and all three combined, and how do you keep the AI part safe (for example, the LLM may advise but never block on its own). Blocking an IP after repeated failures is a solved problem; the evaluation and the safety design are what make this a project.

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
                       database stores events              [Week 4]
                                   |
                                   v
                       detector rules + correlation        [Week 4]
                                   |
                                   v
                       policy   decide: block or not       [Week 5]
                                   |
                                   v
                       enforcer firewall block + expiry    [Week 5]
```

Each stage does one job and hands a clean result to the next. That is why the parser matters: every stage after it works on structured events and never touches raw text.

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
5. **Later stages (not built yet).** The detector sees five such events from one IP inside 30 seconds, raises an incident, the policy approves, the enforcer blocks the IP, and the block expires on its own.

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
| `victim/log_watcher.py` | **Week 1 prototype.** Prints labelled lines. Superseded by tailer + parser + detector, and will be retired when the detector exists. |
| `victim/firewall_probe.py` | **Week 1 prototype.** Demonstrates blocking and unblocking an IP with iptables. It is the starting point for the Week 5 enforcer (which the plan wants on nftables). |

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

### Documents (`docs/`)
| File | What it is |
|---|---|
| `project-guide.md` | This guide. |
| `lab-notebook.md` | Dated record of what was done. Source material for the final report. |
| `adr/ADR-001-event-schema.md` | Decision record: why `Event` looks the way it does. |
| `week1-report.md`, `week3-brief.md` | Week 1 daily report; Week 3 plan. |
| `Project planning documents checklist.md` | The planning checklist. The two `.docx` plans are kept local and are not in git. |

## 5. Plan and status

| Week | Goal | Status |
|---|---|---|
| 1 | Lab: VMs, network, victim services, first logs | Done |
| 2 | Attack scripts, `tailer.py`, `db.py` | Scripts and tailer done (tailer finished in Week 3); `db.py` moved to Week 4 |
| 3 | Parser, with real-log tests and an end-to-end replay | **Done** |
| 4 | Rule detector: sliding window, cross-log correlation, ATT&CK mapping; prototype the nftables enforcer; `db.py` | Next |
| 5 | Enforcer (own process, Unix socket) and policy skeleton. **Gate A:** an attack gets blocked automatically and the block expires | |
| 6 | Incident state machine, startup reconciliation, `replay.py` | |
| 7 | Dashboard v1. **MVP checkpoint** | |
| 8 | ML anomaly detector. **Gate B** | |
| 9 | LLM triage and read-only chatbot | |
| 10 | Policy fusion, feedback loop, evaluation | |
| 11 | Packaging, CI, full test run | |
| 12 | Report, demo rehearsal, buffer | |

The plan's cut order if time runs short: dashboard polish first, then LLM triage and the feedback loop, then the ML scorer. Week 11 testing and Week 12 rehearsal are never cut.

## 6. Design decisions worth knowing

- **Only `Failed password` counts as a failed login.** Each failed attempt also writes a PAM `authentication failure` line. Counting both would double every attempt and trigger the detector too early.
- **A non-existent user produces two events**, `ssh_invalid_user` and `ssh_auth_fail`. The detector must apply its failure threshold to `ssh_auth_fail` only.
- **Usernames cannot spoof the source IP.** The username is attacker-controlled text. The parser takes the *last* "from <ip>" in the line, which is the one the server wrote, so a username like `a from 6.6.6.6 port 1` cannot blame the wrong IP.
- **Timestamps keep their timezone** (`+03:00`), so time-window arithmetic stays correct.
- **The parser never crashes on bad input.** Unrecognised lines return `None`.
- **Web requests with a broken request line still become events** (method and path are `None`), because the IP and status are still a useful signal.
- **Log format.** The victim uses journald-style ISO8601 timestamps and the process name `sshd-session`, not classic syslog. The parser reads `/var/log/auth.log`; `journalctl` output has a different timestamp format and is not supported.
- **The database file stays out of git.** `*.db` is in `.gitignore`. The schema (`db.py`) and the labelled log fixtures are what get committed.

## 7. Running things

Run the tests (works on Windows and Linux; two rotation tests skip on Windows):
```
python -m unittest discover -s victim/tests -v
```
On the victim, the rotation tests run for real. From the host, with key-based SSH set up:
```
tar -cf - victim | ssh kali@192.168.56.10 "mkdir -p ~/sentinel-scratch && tar -xf - -C ~/sentinel-scratch && cd ~/sentinel-scratch && python3 -m unittest discover -s victim/tests"
```
Run the attack (on Kali): `bash attacker/attack_ssh.sh`. Follow the live log (on the victim): `python3 victim/tailer.py /var/log/auth.log`.

The VMs have no internet by default. To pull from GitHub on a VM, toggle its NAT adapter on (`sudo ip link set <iface> up`), pull, and toggle it off.

## 8. Known issues and open items

1. Open questions that only the project owner can answer, both overdue (the plan wanted them by Week 2): Q1, the supervisor's name and the department's rules (writing guide, forms, jury, similarity threshold, report language, interim report, ethics form, IP and AI-use policy, dates); Q6, whether the supervisor accepts an ML scorer plus LLM triage plus chatbot as the required AI.
2. VM stability. The host runs Windows virtualization (Hyper-V / virtualization-based security) underneath VirtualBox, the plan's suspected cause of earlier crashes. The victim has been stable (up more than 4 hours), so nothing was changed. If crashes return, disabling Virtual Machine Platform / WSL on the host is the plan's fix; that is a host security setting and a reboot, so it is the owner's call. Cosmetic boot messages on the victim: a graphics driver complaint (`vmwgfx`) and a `systemd-networkd-wait-online` timeout (a slower boot when the NAT adapter is down).
3. `~/sentinel-scratch` on the victim is a scratch copy used for test runs and can be deleted.
4. Resolved in Week 3: port 80 (nginx is the only listener; Apache is installed but disabled), the clean benign log, and line endings (`.gitattributes`).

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

## 10. Progress log

| Date | Milestone |
|---|---|
| 2026-10-03 | Week 1 complete: lab, victim services, attack scripts, labelled logs, first prototypes, GitHub repo. Repo reorganised into `attacker/` and `victim/`. |
| 2026-10-10 | Week 3 complete: `tailer.py`, `events.py`, `parser.py` (SSH and nginx), ADR-001, 34 tests passing on Windows and the victim VM. Found that both benign samples are contaminated. |
| 2026-10-10 | Week 3 follow-ups: clean baseline `benign-03.log` captured, `.gitattributes` added, port 80 confirmed free of conflict, VM stability assessed. |
