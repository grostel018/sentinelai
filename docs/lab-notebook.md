# SentinelAI — Lab Notebook

## Day 1 — Repo & Tools
- Created git repo, folders: lab/, src/, tests/, docs/, data/
- .gitignore set up (.env, __pycache__, *.db, data/, venv/)
- VirtualBox installed, Ubuntu Server 22.04 ISO downloaded, Kali VM ready

## Day 2 — VMs & Network
- Victim: Ubuntu Server, 2GB RAM, OpenSSH installed
- Attacker: Kali VM
- Host-only network 192.168.56.0/24 — victim .10, attacker .20 (static)
- Confirmed ping + SSH between VMs
- Snapshot taken: "clean-network-ok"

## Day 3 — Victim Log Generation
- nginx installed, testuser created with weak password
- Confirmed /var/log/auth.log and /var/log/nginx/access.log exist
- Watched failed logins appear live with tail -f

## Day 4 — Repeatable Attacks
- Hydra SSH brute-force against testuser, small wordlist
- GoBuster web recon against nginx
- Logs saved to data/: ssh-bruteforce-01.log, recon-01.log, benign-01.log

## Day 5 — Get Ahead
- Wrote src/log_watcher.py: tails auth.log live, classifies events
  (BRUTE-FORCE, INVALID USER, AUTH FAIL, LOGIN OK, ROOT ATTEMPT)
- Wrote src/firewall_probe.py: first contact with iptables via subprocess,
  demos block/unblock cycle, exposes block_ip()/unblock_ip() for Week 3
- Set up GitHub repo (private), SSH key auth from victim VM

## Week 3 Day 1 - Tailer
- Wrote victim/tailer.py: follows a log, tracks the inode, handles rename rotation and copytruncate, only emits complete lines
- 7 unit tests; rotation tests need Linux (Windows cannot rename an open file)

## Week 3 Day 2 - Event schema
- victim/events.py (Event dataclass) and docs/adr/ADR-001-event-schema.md

## Week 3 Day 3 - SSH parser
- victim/parser.py: Failed password -> ssh_auth_fail, Invalid user -> ssh_invalid_user, Accepted -> ssh_login_ok
- Each failed attempt logs BOTH a PAM "authentication failure" line and a "Failed password" line, so only the second is counted
- An attempt on a non-existent user produces ssh_invalid_user AND ssh_auth_fail; the detector must threshold on ssh_auth_fail only
- Captured victim/logs/ssh-invalid-user-01.log from real attempts
- Problem: benign-01.log overlaps ssh-bruteforce-01.log (44 of 50 lines) and contains the Hydra run
- Username cannot spoof the source IP (last "from <ip>" wins); sudo line mentioning "invalid user" ignored

## Week 3 Day 4 - nginx parser
- parse_nginx_line: combined log format, +0300 offset kept, locale-independent month parsing
- Captured nginx-other-01.log: 405 (POST, DELETE), HEAD, query string, malformed request (400), quoted user-agent
- Set up key-based SSH from the host to the victim; ran the full suite on Linux: all tests pass, rotation included

## Week 3 Day 5 - End-to-end
- victim/tests/test_pipeline.py: saved logs and a growing file with split lines replayed through Tailer + parser give the expected events
- benign-02.log is not clean either: it holds an invalid-user attempt and 4 human password typos (user saitama). Useful as a false-positive case for Week 4, not as a benign baseline

## Week 3 follow-ups
- Captured victim/logs/benign-03.log (167 lines, 21 key logins, no failures) as the clean baseline
- Added .gitattributes (LF line endings)
- Port 80: nginx is the only listener; apache2 is installed but disabled and inactive, so no conflict
- VM stability: victim up 4+ hours without crashes; host runs Hyper-V/VBS under VirtualBox; no host changes made

## Week 4-5 (compressed, 2026-10-17) - first live block
- Installed sentinel-nft on the victim; refused to block the host (whitelist); 15 s test block expired on its own
- Live run: Hydra from Kali, incident at +0.4 s, block at ~+1 s, curl from Kali then timed out
- LLM explanation came from the cache (victim has no model), which proves the offline path
- deploy/sentinelctl.sh starts/stops the live pipeline on the victim

## Week 8 (compressed, 2026-10-17) - ML scorer
- features.py (stdlib per-IP features), synth.py (reproducible attack/benign generators)
- ml.py Isolation Forest trained on benign only; ml_train.py; evaluate.py -> docs/evaluation.md
- Held-out eval: rules P/R 1.00/1.00; ml 0.91/0.93 (FPR 0.10); fused 0.91/1.00. Rules win on threshold-shaped synthetic attacks; ML value is stealth attacks (next step)
- ML advisory only; sklearn on desktop (3.12), not on victim (3.14) so live scoring off there
- Updated docs/project-guide.md for the full MVP

## Stealth evaluation (2026-10-17)
- Added ssh_stealth_bruteforce (gaps 20-45s, stays under burst+sustained thresholds) + stealth_dataset
- evaluate.py now reports 3 scenarios: normal, synthetic stealth, real capture
- Synthetic stealth: rules recall 0.00, ML recall 1.00 -> the case for ML
- Real capture slow-attack-real-01.log: 8 real "Invalid user ghost*" attempts ~22s apart from host; rules 2/3, ML 0/3 (22s still fit the enum rule) -> rules and ML complementary, reported honestly
- Demo will be recorded from the desktop (where sklearn/LLM run), not live on the Swift

## SSH-to-Kali hang: root cause + fix (2026-10-17)
- Symptom: ssh kali@192.168.56.20 authenticates then hangs in session setup; wedges after many connections
- Root cause: on Kali, user@1000.service / user-runtime-dir@1000.service time out ("Connection timed out"), so systemd-logind cannot set up sessions and every new login hangs. Almost certainly downstream of the degraded virtualization (Hyper-V/VBS under VirtualBox -> systemd start-timeouts; same root as vmwgfx errors and VM crashes)
- Workaround (host side, no Kali changes): SSH connection multiplexing (ControlMaster/ControlPersist) in ~/.ssh/config as Host kali-attacker, so only ONE session is created and reused. Verified: 15 commands through one master, logind stayed healthy
- Real durable fix: disable Hyper-V/VBS on the host so VirtualBox runs natively (also fixes VM stability). Host security setting + reboot = user decision; not applied
- To clear a wedge if it recurs: reboot Kali (systemctl restart systemd-logind may itself time out)
