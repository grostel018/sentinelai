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
