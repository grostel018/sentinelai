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
