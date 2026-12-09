# SentinelAI — Week 1 Daily Report

**Period:** Week 1 · Days 1–5 **Status:** Complete
**Lab:** VirtualBox host-only network `192.168.56.0/24` — Victim (Ubuntu Server) `.10`, Attacker (Kali) `.20`
**Source of record:** `docs/lab-notebook.md` + git history

> Path note: during Week 1 the files lived in `lab/`, `src/`, and `data/`. They were later reorganized into `attacker/` and `victim/` (see `docs/week2-brief.md`). This report uses the original Week-1 paths to match what was actually done at the time.

---

## Day 1 — Repository & Tooling

**Goal:** stand up the project skeleton and the virtualization tooling.

1. Created the git repository and the folder layout: `lab/`, `src/`, `tests/`, `docs/`, `data/`.
2. Set up `.gitignore` to exclude `.env`, `__pycache__`, `*.db`, `data/`, and `venv/`.
3. Installed VirtualBox.
4. Downloaded the Ubuntu Server 22.04 ISO.
5. Prepared the Kali Linux VM.

**Outcome:** empty but structured repo + both VM base images ready to configure.

---

## Day 2 — VMs & Networking

**Goal:** get the two VMs talking on an isolated network.

1. Built the **victim** VM: Ubuntu Server, 2 GB RAM, with OpenSSH installed.
2. Built the **attacker** VM: Kali Linux.
3. Configured a **host-only network** `192.168.56.0/24` with static addresses — victim `192.168.56.10`, attacker `192.168.56.20`.
4. Verified connectivity: `ping` and SSH both working between the two VMs.
5. Took a VM snapshot named **`clean-network-ok`** as a known-good restore point.

**Outcome:** isolated attacker↔victim lab, reachable and snapshotted.

---

## Day 3 — Victim Log Generation

**Goal:** make the victim produce the logs the detector will later consume.

1. Installed **nginx** on the victim.
2. Created the account **`testuser`** with a deliberately weak password (brute-force target).
3. Confirmed the log sources exist: `/var/log/auth.log` (SSH auth) and `/var/log/nginx/access.log` (web).
4. Watched failed SSH logins appear in real time with `tail -f /var/log/auth.log`.

**Outcome:** victim emits live auth and web logs; confirmed the data pipeline the detector depends on.

---

## Day 4 — Repeatable Attacks & Labelled Data

**Goal:** script reproducible attacks and capture labelled log samples.

1. Ran an **SSH brute-force** with Hydra against `testuser` using a small wordlist
   (`lab/attack_ssh.sh`: `hydra -l testuser -P <wordlist> ssh://192.168.56.10 -t 4`).
2. Ran **web recon** with GoBuster against nginx
   (`lab/attack_recon.sh`: `gobuster dir -u http://192.168.56.10 -w <wordlist> -t 4`).
3. Captured and saved labelled logs to `data/`:
   - `ssh-bruteforce-01.log` — the Hydra run
   - `recon-01.log` — the GoBuster run (web access log)
   - `benign-01.log` — normal/background activity (control sample)

**Outcome:** repeatable attack scripts + a first labelled dataset for building and testing the detector.

---

## Day 5 — Detection Seeds & GitHub

**Goal:** write the first detection code and get the repo onto GitHub.

1. Wrote **`src/log_watcher.py`** — tails `auth.log` live and classifies each line into events:
   BRUTE-FORCE, INVALID USER, AUTH FAIL, LOGIN OK, ROOT ATTEMPT.
2. Wrote **`src/firewall_probe.py`** — first contact with `iptables` via `subprocess`;
   demonstrates a block → verify → unblock cycle and exposes `block_ip()` / `unblock_ip()`
   for use in Week 3.
3. Set up the **private GitHub repository** and configured **SSH key authentication** from the victim VM.
4. Started this lab notebook (`docs/lab-notebook.md`).

**Outcome:** working (tested) `log_watcher.py` and `firewall_probe.py`, both confirmed against a real Hydra attack; repo backed up to GitHub.

---

## Week 1 summary

| Area | Result |
|------|--------|
| Environment | VirtualBox lab, host-only `192.168.56.0/24`, victim `.10` + attacker `.20`, snapshotted |
| Victim | Ubuntu Server + OpenSSH + nginx, `testuser` target, auth + web logs flowing |
| Attacks | Repeatable Hydra SSH brute-force + GoBuster web recon scripts |
| Data | 3 labelled log samples (`ssh-bruteforce-01`, `recon-01`, `benign-01`) |
| Detection | `log_watcher.py` (classify) + `firewall_probe.py` (block/unblock) — tested |
| Ops | Private GitHub repo, SSH deploy auth from VMs |

**Known quirk carried into Week 2:** the victim's auth log uses journald ISO8601 timestamps via `sshd-session` (not classic syslog), and the real brute-force signal is the PAM `authentication failure` line — this shapes the Week 2 parser (see `docs/week2-brief.md`).
