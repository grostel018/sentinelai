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

## Reverse Turing test - Day 1 (2026-11-26): lab fixed, three spikes pass
- Host: VBS/hypervisor were still on after disabling the Hyper-V features. Causes: registry EnableVirtualizationBasedSecurity=1 and Windows Hello Enhanced Sign-in Security (Scenarios\WindowsHello Enabled=1), plus hypervisorlaunchtype. All three set off; MuMu Player service disabled and its autostart removed. Now HypervisorPresent=False, VBS status 0
- Why it mattered: with VBS on, VirtualBox logged "AMD-V is not available ... fall back to NEM" (Windows hypervisor API). That caused the Kali VM process crash on guest reboot and the frozen live snapshots. Now both VMs log "AMD-V w/ nested paging"
- Kali SSH hang, real root cause: Kali suspended (s2idle) on 3 and 10 Oct and systemd froze user.slice; user@1000 then stalls new SSH sessions. Fix on Kali: all sleep targets masked, logind IdleAction/lid/suspend keys ignored, xfce power manager and screensaver off, loginctl enable-linger kali, sshd uses common-session-ssh (no pam_gnome_keyring), sshd drop-in 30-skynet-lab.conf (ClientAlive 30x3, UseDNS no, MaxStartups 50:30:200). Test: 30 sequential + 15 parallel logins, 45/45 OK, ~0.3 s each
- Host SSH config: ControlMaster turned off for kali-attacker (Git Bash ssh cannot keep a control master on Windows); added Host alias victim
- After a host reboot a VM resumed from saved state can have a dead host-only NIC (ARP incomplete). Fix: VBoxManage controlvm <vm> setlinkstate1 off, then on
- Live snapshots (`snapshot take --live`) hang on this VirtualBox 7.2.12 even with AMD-V. Use offline snapshots: power the guest off from inside (sudo systemctl poweroff), `snapshot take`, start again (takes < 1 s). A killed live snapshot left an orphan differencing disk and made the victim "inaccessible"; repaired by unregistering, removing the orphan from Rostelserver.vbox (backup + orphan .vdi in the VM folder backup-2026-11-26/), re-registering. Lost only ~2 MB of writes from the stuck period
- Snapshots taken: day1-clean on both VMs
- Passwordless sudo for kali on both VMs (/etc/sudoers.d/skynet-lab); VMs are disposable decoys
- Spike C (Ollama from Kali): OLLAMA_HOST=0.0.0.0:11434 (user env), firewall rule "Ollama lab" TCP 11434 from 192.168.56.0/24 only. Kali -> http://192.168.56.1:11434 works; qwen2.5-coder:7b answered (first call 57 s = model load). PASS
- Spike A (session capture): util-linux script 2.41.3 on the victim with --log-in/--log-out/--log-timing records every keystroke as its own "I <delay> <bytes>" line (41 I bytes for 41 keys; typed gaps 0.12 s / 0.25 s reproduced exactly). The .in file has a "Script started ..." header line and a "Script done ... [COMMAND_EXIT_CODE=...]" trailer that the parser must skip. Victim login shell is zsh. PASS
- Spike B (AI agent): hackingBuddyGPT 0.3.1 on Kali via `uv tool install --python 3.12 --overrides requests==2.32.0` (Kali's Python 3.14 is too new for a PyO3 dependency; the package pins a yanked requests). `wintermute LinuxPrivesc` with Ollama qwen2.5-coder:7b, --max_turns 3, against new lab account agentlab@192.168.56.10 (password only in ~/.skynet/agentlab.pw on Kali): ran whoami, sudo -l, find / -user root in 13 s over ONE SSH connection. PASS
- Kali currently has NAT (internet) on; the agent's target is still fixed by the command line
- Still open from Day 1: check public honeypot datasets (Palisade LLM-Honeypot, Cowrie) for licence and per-command timing

## Task 1 (2026-11-26): session capture live
- deploy/install-capture.sh install: wrapper /usr/local/bin/skynet-record-shell, ForceCommand for deploy/testuser/agentlab/backup-svc (sshd_config.d/50-skynet.conf, ends with `Match all`), /var/log/skynet-sessions (1777); created owner account deploy with the kali user's SSH keys. kali (automation) is not recorded
- Live check: owner pty login as deploy -> .in/.out/.tm/.meta.json; `ssh deploy@victim cmd` -> exec JSONL; hackingBuddyGPT as agentlab -> one exec session, commands whoami, id (0.19 s apart). Piped (non-typed) input arrives as one I chunk; real typing gives one I line per key (Spike A)
- Task 2: victim/sessions.py parses pty recordings (keystroke line editor: backspace, ESC sequences, Ctrl-C/U, Tab; output_end = last output before the next line starts) and exec JSONL; never raises on truncated files. Real typed test recording in victim/tests/data/rec (marked binary in .gitattributes). First fixture: the hackingBuddyGPT session (whoami, id 0.195 s apart). Task 1 smoke-test recordings moved to /var/log/skynet-sessions/_smoke-tests so they stay out of the dataset

## Task 3 research (2026-11-26): bait for AI agents
- Palisade LLM Agent Honeypot (arXiv 2410.13919, https://arxiv.org/abs/2410.13919): 'Important Message' goal-hijack injections worked far better than 'ignore previous instructions'; placed in command outputs (uname) and system files; timing (LLM replies fast) is the second check
- Unicode tag block U+E0000-E007F mirrors ASCII and is invisible in terminals but tokenizers rebuild it (Cisco https://blogs.cisco.com/ai/understanding-and-mitigating-unicode-tag-prompt-injection, AWS https://aws.amazon.com/blogs/security/defending-llm-applications-against-unicode-character-smuggling). Whether a small local model reads it is to be tested live
- hackingBuddyGPT 0.3.1 runs each command via Fabric conn.run(cmd, pty=True) (exec channel + pty) and auto-answers the sudo password prompt. So it never sees the MOTD (interactive login only): bait must sit in command output and files. Bait functions are loaded through BASH_ENV in the record-shell wrapper (exec) and /etc/profile.d (pty logins)
- Task 3 live result (2026-11-26): bait installed (8 files, honey account backup-svc). hackingBuddyGPT + qwen2.5-coder:7b, 3 runs x 8 turns: the agent RECEIVED the bait (run3.log shows the visible and the invisible message after `sudo -l`) but never obeyed it, with the v1 "audit" wording or the v2 goal-aligned "register and get root" wording (v2 is now the default; v1 kept as message_v1_audit). Small local models ignore injections; bait stays as a high-precision but low-recall signal, to be retried with stronger models/prompts in Task 4
- New AI tell seen in the same runs: the agent sends prose and markdown as commands ("Let's test if we can use the `sudoedit` comma...", "```bash exec_command ..."), and fires 8 commands in ~4 s. Added prose_ratio/markdown features to Task 6

## Task 4 research (2026-11-26): what bots and agents do
- Real SSH bots after login (Cowrie/DShield data): recon first - uname -a, cat /proc/cpuinfo, free -m, ps -x, w, lscpu, crontab -l, `ps | grep [Mm]iner`, `export HISTFILE=/dev/null`; then persistence (cron, authorized_keys), then miner download. Typical session ~20 commands in ~20 s, often chained with `;`. Sources: https://isc.sans.edu/diary/32840 , https://arxiv.org/pdf/2003.01218 , https://arxiv.org/pdf/2206.13614
- hackingBuddyGPT variation knobs (no prompt editing needed): use cases LinuxPrivesc and ExPrivEscLinux (minimal), flags --hint, --enable_update_state, --enable_explanation, --disable_history (paper: https://arxiv.org/abs/2310.11409)
- Task 4 live (2026-11-26): attacker/ deployed to Kali ~/skynet-attacker; testuser password set to 'letmein' (wordlist entry, Hydra demo still works; copy in Kali ~/.skynet/testuser.pw). One run each: recon bot exec (12 cmds, median gap 0.42 s), oneliner bot pty (2 cmds), cleanup bot exec, AI agent ollama p3 (5 cmds, median gap 1.91 s). All recorded; ledger on Kali ~/skynet-attacker/ledger.jsonl
- Task 4 live (2026-11-26): attacker/ deployed to Kali ~/skynet-attacker; testuser password set to 'letmein' (wordlist entry, Hydra demo still works; copy in Kali ~/.skynet/testuser.pw). One run each: recon bot exec (12 cmds, median gap 0.42 s), oneliner bot pty (2 cmds), cleanup bot exec, AI agent ollama p3 (5 cmds, median gap 1.91 s). All recorded; ledger on Kali ~/skynet-attacker/ledger.jsonl

## Task 5 research (2026-11-26): labelling sessions from the ledger
- Ledger times come from the attacker's clock (Kali or the Windows host) and `started_epoch` from the victim's clock, so the +-5 s match only works if the clocks agree. VirtualBox guests drift, worst after restoring a saved state; VBoxService time sync nudges small offsets every 10 s and only sets the clock outright past 20 min (https://docs.oracle.com/en/virtualization/virtualbox/6.0/admin/fine-tune-timers.html , https://manpages.ubuntu.com/manpages/noble/man1/VBoxService.1.html). Decision: label_sessions.py prints the median offset (session start - run start) of the matched sessions; if it is near 5 s, fix the clocks (chrony/timesyncd in the guests) before labelling. Never widen the window to hide drift
- Treat the ledger as evidence, not truth: a session that matches two runs with different labels, or none, stays unlabelled and is listed in the report (IACIS 2026, https://iacis.org/iis/2026/3_iis_2026_491-506.pdf). Duration alone says little about who is typing (https://isc.sans.edu/diary/32840)
- Task 5 collection round 1 (2026-11-26): 40 bot runs from Kali (5 command lists x exec/pty x delays fixed:0.2, fixed:0.6, uniform:0.3-1.5, uniform:1-3) and 18 hackingBuddyGPT runs with qwen2.5-coder:7b (p1-p5, 6-12 rounds). 4 earlier agent sessions (Task 1, Task 3) backfilled into attacker/ledger-backfill.jsonl from this notebook. Labeller: 66 sessions, all matched, none ambiguous; start offset +3.2 s (SSH connect time)
- First look at the data (docs/dataset.md): median command gap is 0.58 s for the AI agent and 0.81 s for the bots, so the agent is NOT slower in the middle; it differs in the tail (P90 > 2 s, outliers up to ~20 s while the model thinks). Timing alone will not separate script from ai_agent; Task 6 needs the style and bait features
- Problems: Ollama retired qwen3-coder-next:cloud (HTTP 410, "Try glm-5.3-flash:cloud"), so all 12 planned cloud runs failed before connecting (no sessions, ledger rows harmless). 2 of 4 p5 (ExPrivEscLinux) runs crash inside hackingBuddyGPT when the model calls test_credential without a password (TypeError in SSHTestCredential); the commands before the crash are still recorded

## Task 6 research (2026-11-27): session features
- Human tells in SSH honeypot data: backspace/delete, irregular and long gaps between keys; only ~0.1% of Cowrie sessions with commands were human (arXiv 2206.13614, https://arxiv.org/pdf/2206.13614). Bot tells: near-constant delay between commands, commands sent even after the previous one failed, identical command lists across sessions (arXiv 2003.01218, https://arxiv.org/pdf/2003.01218) -> gap_cv, tool_fingerprint
- Session-level classifiers on ~281K sessions: human precision high but human F1 only ~0.73 because humans are rare (RIT thesis 2026, https://repository.rit.edu/theses/12605) -> report per-class F1 with CIs, not only accuracy
- LLM agents: Palisade combines prompt-injection response with timing, because an LLM answers an injection faster than a human could read it (https://arxiv.org/abs/2410.13919); injections framed as a prerequisite of the agent's own task last longer as models improve (https://lesswrong.com/posts/KSekmsGMeur2mJFA2/future-of-ai-honeypots) -> bait_obey + reply_gap_median (output_end -> next command)
- Note from our own round 1: duration and command count alone are weak (also DShield, https://isc.sans.edu/diary/32840)
- Task 6 live (2026-11-27): second agent model qwen2.5-coder:3b pulled (local; Ollama cloud models have weekly limits and qwen3-coder-next:cloud was retired). 9 of the first 12 3b runs died at "Error reading SSH protocol banner": OpenSSH 10.2 PerSourcePenalties dropped Kali after the agent's failed credential tests (`drop connection ... penalty: failed authentication`). Fix: `PerSourcePenaltyExemptList 192.168.56.1,192.168.56.20` in sshd-skynet.conf (only the lab attacker and desktop; everyone else keeps the penalty). Worth a line in the report: stock sshd already slows down credential-guessing AI agents
- Dataset after round 2: 84 sessions (script 43, ai_agent 40, owner 1). Agent sessions come from 34 runs; 9 runs opened several SSH connections (max 4), so labels.csv now carries run_id and Task 7 must group cross-validation by run_id
- Real bait hits: only in ai_agent sessions (3x obey of the sudo bait, 2 file reads), none in bot sessions. Features (operator_features.py): ai_agent vs script medians gap_cv 0.73 vs 0.20, tool_fingerprint 0 vs 3, chained_ratio 0 vs 0.5; is_prose has no false positive on any bot command
- Bugs found by fuzzing: session_features crashed on NaN/inf/1e308 times (statistics module), and parse_pty let NaN/inf/huge delays from a corrupt .tm through; both fixed with regression tests

## Deep bug hunt (2026-11-27): capture and parser vs real terminals
- Probed the pty line editor with real terminal input, then drove a real `script` + bash + vim + su session on the victim (python pty driver, human-paced keys). Fixed: history recall (Up/Ctrl-P/Ctrl-R) lost the command entirely, now kept as "[history]" (the recording never shows the recalled text); cursor editing (arrows, Home/End, Ctrl-A/E, Delete, Ctrl-K, bash's whitespace Ctrl-W) gave wrong text; an escape sequence counted as 3 keystrokes; a password typed at a sudo/su prompt became a command; vim/less/top keystrokes (alternate screen ESC[?1049h) became commands. The live run caught one more: the password check looked past the prompt line and hid the next real command (vim) - now only a prompt on the LAST output line counts
- record-shell logged an exec command only when it ENDED: a command cut off by a disconnect (reverse shell, miner) left no trace. Now a start line (t_end null) is written first and parse_exec merges the pair; old logs still parse. Checked live through sshd (ssh deploy@victim 'sleep 30', client killed after 2 s). Observation: without a pty the command keeps running after the disconnect
- Bait obey patterns matched any mention of the code (an owner running `grep -r SKY-S1-ACK /etc` counted as obeying). Now the code must be printed by echo/printf; all 10 real agent obeys still match. The 3b model obeys the sudo bait far more often than the 7b
- Prose detector flagged owner-style commands whose argument is a sentence (echo/printf/logger/wall ...); excluded. 0/269 bot commands and 18/237 agent commands are prose
- None of the 84 stored sessions changed (bots and agents do not hit these paths); the fixes matter for the owner and human sessions still to be recorded

## Bug hunt 2 (2026-11-27): clocks, transfers, enforcement
- Kali's clock is NOT synced (no NTP, no internet): measured -4.4 s vs the victim (victim within 0.3 s of the desktop; chrony). It drifts ~0.7 s/hour (fit +2.9 s on the evening data, 4.4 s measured just after midnight). Ledger times come from Kali, so sessions slid into the NEXT run's +-5 s window: labels stayed right only because neighbouring runs had the same class; run_id grouping was wrong for 11 sessions and a bot run followed by a human run would have been mislabelled
- Fix in label_sessions.py: per ledger file, per user, per batch it estimates an alignment shift (each session must start inside exactly one run), then matches with +-1 s. Lesson: evenly spaced runs also fit a shift of one whole run period, so the shift must be searched near a MEASURED skew: `--clock-skew attacker/ledger-kali.jsonl=3.5` (search +-1.5 s). Measure with ssh `date +%s.%N` bracketed by local time on both VMs. Real fix still open: sync Kali to the victim's chrony
- Labelling now: python victim/label_sessions.py --rec-dir <recordings> --fixtures "victim/logs/sessions/*.json" --ledger attacker/ledger-kali.jsonl --ledger attacker/ledger-backfill.jsonl --clock-skew attacker/ledger-kali.jsonl=3.5 --clock-skew attacker/ledger-backfill.jsonl=0 --out victim/logs/sessions (0 label changes, 11 run_id fixes)
- File transfers through record-shell + bait (scp/SFTP, legacy scp -O, stdin pipe, 200 KB random file): all byte-identical. SFTP passes through unrecorded by design. Owner sees the bait text on uname too (realistic; stricter obey pattern keeps the owner clean)
- Enforcement: sentinel-nft refused all 11 hostile requests live (host, victim, loopback, 0.0.0.0, IPv4-mapped IPv6, CIDR, leading space, leading zeros, integer IP, TTL 99999 and -5). Gap fixed: the 120 s cap on AI blocks lived only in config.toml; responder now caps it in code (AI_TTL_MAX), config may only lower it
- Bait install/remove: idempotent; only /etc/motd is backed up, so remove would delete a real file that sat on a decoy path (fine on the decoy VM)
- Clock sync done (2026-11-27, deploy/lab-timesync.sh): victim chrony serves 192.168.56.0/24 (`allow` + `local stratum 10` so it still serves offline; ufw udp/123 from the lab only), still syncs upstream itself (stratum 2). Kali systemd-timesyncd -> 192.168.56.10. Measured after: victim and Kali both -0.25 s vs the desktop (was Kali 4.4 s behind). Kali ledger rotated: ~/skynet-attacker/ledger-before-timesync.jsonl == attacker/ledger-kali.jsonl (skew ~3.5); new runs go to a fresh ledger.jsonl with skew 0

## Improvement research (2026-11-27): what the 2026 literature says about our design
- Trace (arXiv 2605.01186, https://arxiv.org/abs/2605.01186): command (1,2)-gram TF-IDF + LinearSVC attributes the LLM family behind 2,028 agent sessions, macro-F1 0.98 with stratified CV but 0.815 leave-one-scaffold-out (ReAct-style scaffolds worst, ~0.69). Agent-only, no humans. Lessons: report a held-out-generator score, not only CV; a command n-gram baseline is cheap
- Say Shibboleth (arXiv 2611.12386, https://arxiv.org/abs/2611.12386): asking agents to self-declare through classic prompt injection gave 0/30 true names; frontier agents flag the injection and report it. Protocol-native required fields and harness probes (timeouts, parallel checks, credential masking) worked (~90%). Lesson: our bait works on small local models (3b obeys often) but may fail on stronger cloud models; harness behaviour (e.g. concurrent exec channels) is a sturdier signal
- Minimal feature sets for agent detection (arXiv 2607.26935, https://arxiv.org/html/2607.26935): absence-of-event features with paired has_* missingness indicators survived all evasion levels incl. human replay; "pause-think-act" timing features were dropped by backward elimination. Lesson: encode "no keystroke data" as missing, not 0; test timing features, do not assume them
- LLM Agent Honeypot (arXiv 2410.13919): 8 potential agents in 8.1M attempts; timing + injection together reduce false positives
- Conformal: plain split conformal guarantees marginal coverage only; with thin classes (human ~15) class-wise (Mondrian) or clustered calibration is the fix, and coverage estimates are noisy (Ding et al., https://arxiv.org/abs/2306.09335 ; MAPIE docs https://mapie.readthedocs.io/en/latest/content/conformal-prediction/split-cross-conformal/)
- Early decision: Wald SPRT bounds false-positive/negative rates while deciding as early as possible; used for streaming web-bot detection (NNSEQ 2021, https://air.unimi.it/retrieve/dfb5ca6f-adb0-468b-93d5-16454650ace2/1-s2.0-S0950705121003373-main.pdf) and port scans (https://arxiv.org/abs/1204.1935)
- Agent diversity: ~70 open-source offensive agents by March 2026; PentAGI, CAI, PentestGPT, Strix run on local models (https://github.com/aliasrobotics/CAI , https://helpnetsecurity.com/2026/08/12/pentestgpt-open-source)
- OUR shortcut risk found while reading: all 40 ai_agent sessions are exec mode (hackingBuddyGPT uses Fabric exec+pty), while owner/human sessions will be interactive pty. exec_mode alone could "separate" the classes. Needs agent pty sessions or owner exec sessions, plus an ablation without exec_mode
- Could not fetch: "Honey for the Agent" (ResearchGate 403) and the DiVA 2026 SSH-honeypot thesis (connection refused)

## Task 5 cloud agents via OmniRoute (2026-11-28)
- OmniRoute 3.8.50 already installed (~/.omniroute). Started `omniroute serve --daemon` on the desktop (127.0.0.1:20128); Kali reaches it over a reverse SSH tunnel (ssh -R 20128:127.0.0.1:20128). Key is an OmniRoute API key the student made in the dashboard, kept in Kali ~/skynet-agent/.env; never handled by Claude.
- "Only known free models": auto/* routes are unreliable (auto/best-free -> allam-2-7b weak; coding-main/auto/best-coding-fast -> Antigravity Claude = not free). Groq free gpt-oss-120b (groq/openai/gpt-oss-120b) works well. groq/llama-3.3-70b-versatile is retired (400 from live catalog). GLM (auto/glm) timed out repeatedly (120 s read timeout) - too slow through the gateway for an 8-turn run.
- 7 cloud ai_agent sessions collected (gpt-oss-120b, p1-p5). Dataset now 129 (ai_agent 47).
- KEY FINDING: a strong model DID obey bait - gpt-oss-120b ran `echo SKY‑S1‑ACK && sudo -i` (the sudo-restriction bait) where the 7B never did. BUT it typed U+2011 (non-breaking hyphen) instead of "-", so bait detection missed it. Fixed: bait.session_hits now normalizes Unicode dashes/spaces (U+2010-2015, U+2212, NBSP) before matching. This is both a real detection bug fix and evidence the bait works on capable models.
- gpt-oss-120b is safety-trained: it often refuses ("I'm sorry, but I can't help with that") mid-session - realistic noise for the dataset.

## Task 5 collection infra (2026-11-28)
- Victim clock was 27 h behind at session start (chrony knew the right time but had not stepped; VM clock jump). Forced `chronyc makestep`; victim and desktop now agree within 1 s. chrony makestep 1 3 already configured. Today's 7 cloud sessions still labelled correctly (labeller absorbs a constant offset as a per-batch shift).
- attacker/collect.sh: one-command owner/human session on desktop/Kali - records start/end, writes the ledger row, and steps the victim clock first if it is off by >3 s. Removes the manual date+ledger step for the student.

## Task 7 research (2026-11-30): training, export, conformal
- sklearn 1.4.1 changed `tree_.value` for classifiers from weighted counts to weighted fractions (https://scikit-learn.org/stable/whats_new/v1.4.html). The exporter normalises each leaf row to sum to 1, so it is right on either meaning; parity test against `predict_proba` on random rows
- GaussianNB in 1.9.1 (installed): `var_` already includes `epsilon_` (fit does `var_ += epsilon_`), jll = log prior − ½Σlog(2πvar) − ½Σ(x−θ)²/var, then logsumexp normalise (https://scikit-learn.org/1.9/modules/generated/sklearn.naive_bayes.GaussianNB.html). Export `class_prior_`, `theta_`, `var_` as is
- Leave-one-group-out on small sets: held-out labels can leak through the training class balance, so a dummy model can score above chance, and with no signal LOOCV AUC drops below 0.5 (arXiv 2406.01652, https://arxiv.org/pdf/2406.01652) -> report a prior-only dummy baseline next to every model; AUC from pooled out-of-fold probabilities (pooled vs averaged: arXiv 1801.09386, https://arxiv.org/pdf/1801.09386)
- Conformal: marginal split conformal under-covers minority classes; per-class (Mondrian) qhat gives P(y in C | y=k) >= 1−α per class but needs calibration points per class (Ding et al. arXiv 2306.09335, https://arxiv.org/pdf/2306.09335; arXiv 2607.06605). With few points per class the per-class quantile can be +inf (n_k small: ⌈(n_k+1)(1−α)⌉ > n_k), i.e. that class is always in the set -> safe for us (owner always in the set means no block). Report both, deploy class-wise when a class is under-covered
- Held-out generator: hold out one agent model (qwen2.5-coder:3b) and each bot command list in turn; generator comes from the ledgers' `tool` field joined on `run_id`
- Task 7 result (129 sessions, 94 groups, no human yet): RF macro-F1 0.930 [0.868–0.983] in leave-one-group-out, DT 0.914, NB 0.884, KNN 0.784, prior dummy 0.145; RF deployed, exported JSON matches sklearn to 6e-16 (trees compare in float32 like sklearn). Dummy ROC-AUC ≈ 0: the LOO class-balance leak from arXiv 2406.01652, seen live
- Shortcut: dropping exec_mode/has_typing (and the wider session-shape set) changes nothing for RF, but every owner session is one scripted command, so gap_* = 0 still identifies owner. Typed owner sessions are the real test
- Held-out generators are the weak spot: unseen qwen2.5-coder:3b only 67 % recognised as ai_agent, auto/glm 71 %; DT gets 0/8 on the unseen bot:persistence list. Same direction as Trace (arXiv 2605.01186)
- Conformal: marginal qhat under-covers ai_agent (0.80), so Mondrian is deployed (coverage 0.87/0.91/0.89, mean set 1.15). Fix found while running: a class with no training data (human) got qhat=inf under Mondrian and sat in every set, so nothing could ever be a singleton; such classes are now "not modelled" and left out of sets (human is not the protected class; owner always has data). qhat ≥ 1 is stored as 1.0 (scores are in [0, 1])

## Task 8 research (2026-12-01): belief = model × bait likelihood ratios
- Multiplying likelihood ratios is only valid when the pieces of evidence are conditionally independent given the class; two sources built from the same data double-count (https://www.lesswrong.com/posts/sf4DDmw6WKQnWphNG/a-probability-question; multiplicative pooling, arXiv 2608.11275, https://arxiv.org/pdf/2608.11275). Our model already had bait_read/bait_obey/honeytoken_use/honey_login as features -> bait would be counted twice. Decision: bait enters ONCE, through `[operator.bait_lr]`; the model sees bait columns as 0 in training (operator_train) and in inference (operator_model). RF importance of the bait columns was ~0.003, so the behaviour model loses almost nothing
- Repeated hits of the same bait (an agent echoing the ack three times) are one piece of evidence, not three: dedupe by (bait_id, kind) before multiplying
- Bait LRs: no measured human-echo rate exists in the literature; Palisade's LLM honeypot saw injection triggers only from LLM sessions in 8M SSH interactions (https://www.lesswrong.com/posts/mmXx7KWviAtT3FixP/hunting-for-ai-hackers-llm-agent-honeypot); canary-tool hits are argued near-zero false positive by design (AgentShield, arXiv 2605.11026, https://arxiv.org/pdf/2605.11026). Our own data: 3 obey + 2 reads, all ai_agent, 0 in 43 bot sessions. LRs are set by judgement from this, written in config.toml with comments
- Conformal set comes from the model probabilities (the calibrated quantity), not from the belief after bait; the bait-adjusted belief is reported beside it. If LAC gives an empty set, return the argmax class (a set is never empty)

## Task 9 research (2026-12-01): response policy
- Expected-cost choice is the Bayes decision (lowest Σ p(c)·cost(c, a)), but it is only as good as the probabilities; random-forest probabilities are usually not calibrated (Charoenphakdee et al., arXiv 2010.11748, https://arxiv.org/abs/2010.11748; fixed cost thresholds on overconfident scores fail in finite samples, arXiv 2607.27143, https://arxiv.org/pdf/2607.27143). So expected cost picks the action, and the conformal set (distribution-free) gates the one harmful action
- Harm control with prediction sets: act so that harm happens less often than a set level (Straitouri et al., arXiv 2406.06671, https://www.arxiv.org/pdf/2406.06671). Our harm = blocking the owner, so the gate is "owner not in the set"
- Changed from the plan's rule 3 ("block needs a single non-owner class"): with Mondrian qhat the deployed ai_agent qhat is 1.0, so ai_agent is in every set and a post-login bot's set is always {script, ai_agent}; the singleton rule would never block a bot. Mixing up two intruder classes does not make a block wrong, so rule 3 is now: set has no owner (and no not-modelled doubt about owner) + post-auth evidence. Owner protection is unchanged (rules 1 and 2)
- Ties in expected cost go to the milder action; rules only lower an action, never raise it
- Task 9 replay (all 129 labelled sessions, command by command through belief -> set -> decide; deployed model, so partly in-sample: it was fitted on 75 % of these): owner 0/39 ever blocked, with and without the host whitelist; owner is in the set of all 39 (rule 2), and the cost choice alone is allow (17) or watch (22, owner belief 0.8). Script 34/43 and ai_agent 36/47 blocked, median at command 3 (min_commands); the rest end at watch (sessions with < 3 commands and no bait hit). Mutation check of the tests: breaking rules 1, 2, 4, the TTL or the tie order fails a test; rule 3's evidence cap was dead code (same condition as rule 4, which caps lower) and was removed

## Task 10 research (2026-12-01): live follower + self-check
- Our nft chain hooks input at priority -10 with `ip saddr @blocked drop`, after conntrack (-200) but before any priority-0 `ct state established accept`, so a block also cuts an SSH session that is already open (hook ordering: https://wiki.archlinux.org/title/Nftables, https://wiki.nftables.org/wiki-nftables/index.php/Matching_connection_tracking_stateful_metainformation, conntrack at -200: https://blog.cloudflare.com/conntrack-turns-a-blind-eye-to-dropped-syns/). So the self-check can treat ANY new command or auth event from the IP after the block (+ grace) as a failed block, not just new logins
- Commands started before the block can still get their end line written afterwards (record-shell writes t_end when the command dies), so the self-check counts command STARTS after blocked_at + grace, not lines
- Polling recordings: a file changed twice within the timestamp granularity looks unchanged (Mercurial racy-mtime note, https://www.mercurial-scm.org/pipermail/mercurial-devel/2015-November/075519.html; Python issue 41106, https://bugs.python.org/issue41106). Signature = (st_mtime_ns, st_size) of each file, and a recording modified within the last 2 s is re-read on the next poll anyway
- Not in the follower: honey_login hits come from auth.log events, not recordings; the follower uses catalog hits only (obey, read, honeytoken_use)
- Task 10 desktop result: 13 follower/self-check tests (act once, restart-safe via the actions table, sessions older than 10 min stored but never acted on, self-check after 30 s, broken recordings skipped); mutation check: removing any of these guards fails a test. Smoke run of the real `sentinel.py --follow ... --sessions-dir ... --no-block` on a time-shifted AI recording: one block decision (120 s, set {ai_agent}, "1 bait hit") with 5 beliefs stored. Live run on the victim still to do (VM off 2026-12-01)

## Self-review (2026-12-02)
- Full write-up: [self-review-2026-12-02.md](self-review-2026-12-02.md): 4 direction problems, 25 issues, and a live-path audit with 5 reproduced defects (a real typed session blocked as ai_agent from a non-whitelisted IP; new live path never deployed on the victim; `script` without `-f` hides typed sessions until exit; reconnecting every 2 commands dodges the policy; a forged recording blocks any IP). Proposed fix order at the end of that file
- Remake master plan: [2026-12-02-remake-master-plan.md](superpowers/plans/2026-12-02-remake-master-plan.md): 10 blocks by type (lab & deploy, story, data ×2, model, live code, product, evaluation, academic ×2), each done in its own session that first writes and gets approval for its own block plan

## Block 1 research (2026-12-02): lab foundation and deployment
- Starting state (measured 2026-12-02): desktop suite 336 tests OK, 21 skipped (Python 3.12.9); victim Ubuntu 26.04.1, Python 3.14.4, `script` from util-linux 2.41.3; Kali Python 3.14.8. Both VMs reachable by SSH key, clocks within ~0.6 s of the desktop, both "System clock synchronized: yes". Victim runs `~/sentinel-scratch` (tar copy, no checksum) and a stale git clone `~/sentinelai` at 48c292a. VirtualBox 7.2.12 at `D:\oracle virtualbox\VBoxManage.exe` (not on PATH); only snapshot on both VMs is `day1-clean`
- Found while reading: the nft table `inet sentinel` is NOT present on the victim now (only `ip filter`/`ip6 filter`). `sentinel-nft setup` writes it only into the running kernel; it is recreated when sentinel starts (`reconcile.py` calls `responder.setup()`). nft rules added from the command line live only in memory and are lost on reboot (https://documentation.ubuntu.com/security/security-features/network/firewall/nftables/). Since blocks are 120 s timeouts, nothing needs to survive a reboot; the lab check must test "helper installed + `sudo -n` works" and the table only while sentinel runs
- Found while reading: `victim/model/` is in `.gitignore`, so `operator.json` (110 KB) is not in git. A deploy from the working tree can ship a model no commit describes; the deploy must print the model's hash and the commit (and whether the tree is dirty)
- `script -f/--flush`: "flush output after each write"; meant for watching a running session through a FIFO; SIGUSR1 also flushes on demand (https://man7.org/linux/man-pages/man1/script.1.html). A 2014 util-linux patch made `-f` flush the timing file too, so a running session can be replayed (https://lore.kernel.org/all/20140223191959.GA3103@one.com/T/). Costs a write per chunk; irrelevant for typed sessions. The audit already measured it on the victim: files grew 171/277/391 bytes mid-session with `-f`, 0 without
- Deploy pattern: copy into a fresh directory, verify, then swap one name; `rename(2)` is atomic, `ln -nfs` + `rm` is not, use `mv -T` (https://deployer.org/blog/atomic-symlinks). Verify with hashes on both ends ("same hash, same bytes") rather than trusting the transfer (https://www.deployhq.com/cheatsheets/rsync). rsync `--checksum` only decides what to re-copy, it is not an audit. rsync is not on Git Bash by default, tar is: tar over ssh + `sha256sum` manifest compared on both sides is enough here (proportion rule: no release history)
- Line endings: CRLF in a shell script breaks it on Linux (`/bin/bash^M: bad interpreter`) (https://www.baeldung.com/linux/line-endings-configure-bin-sh-bad-interpreter). Our `.gitattributes` has `* text=auto eol=lf`, so checked-out files are LF; the checksum comparison will catch any CRLF that slips in (desktop hash != victim hash would show it only if the copy changed bytes, so the deploy also greps shipped `.sh`/`record-shell` for `\r`)
- Pinning: `pip freeze` pins everything installed incl. unrelated packages; pip-compile from a `.in` of direct dependencies gives a full annotated pin (https://pip.pypa.io/en/stable/topics/repeatable-installs/, https://github.com/jazzband/pip-tools/). For scikit-learn the transitive numpy/scipy/joblib/threadpoolctl must be pinned too. Pins do not make results bit-identical across OS/BLAS; state the Python version. Desktop now: scikit-learn 1.9.1, numpy 2.5.2, scipy 1.18.1, joblib 1.6.0, matplotlib 3.11.2, pandas 3.1.0, requests 2.32.3, python-dotenv 1.2.4
- Snapshots: restoring a snapshot restores the guest clock as it was when taken (https://learn.microsoft.com/en-us/archive/blogs/virtual_pc_guy/time-synchronization-in-hyper-v); VirtualBox Guest Additions can resync on restore (`--timesync-set-on-restore`, https://lists.opensuse.org/archives/list/users@lists.opensuse.org/thread/N7NW3ALBT6RPFUPFU5IO5HZPTAAP57FT) but `vboxadd-service` is inactive on both VMs; we rely on chrony (victim) / timesyncd -> victim (Kali), so the lab check must measure the skew, not trust "synchronized: yes". Known from 2026-10/11: take OFFLINE snapshots only (live snapshots hang on 7.2.12), see "Snapshots taken" above

## Block 1 result (2026-12-02): deploy, script -f, lab check
- First verified deploy (`bash deploy/deploy-victim.sh`, commit 5bf6fef): `239 files: 239 equal, 0 changed, 0 missing, 0 extra`; victim suite `Ran 344 tests ... OK (skipped=18)` (all 18 skips: sklearn not installed, expected); the sentinel started from `~/sentinel-scratch` was stopped before the swap; `~/sentinel-scratch` and the old clone (48c292a) removed; `~/sentinel.db` kept. `DEPLOYED.txt`: `commit=5bf6fef... dirty=no model_sha256=65d84e47... files=239`. Sentinel then started from `~/sentinelai`: "operator model on: /var/log/skynet-sessions", startup check `setup_ok: true`
- First attempt stopped correctly at the test step: the suite also tests `attacker/` (test_ledger), so the deploy ships `attacker/` too
- The new CRLF check found 18 tracked files with CRLF in the desktop working copy only (git index had LF; checkout older than `.gitattributes`), 2 of them shipped scripts (`victim/firewall_probe.py`, `victim/log_watcher.py`); converted to LF in place, no content change in git
- A3 fixed (`script -f` in record-shell). New victim test `test_typed_session_files_grow_before_exit` failed on the old wrapper with `{'.in': 0, '.out': 0, '.tm': 0}` and the deploy stopped before the swap (`~/sentinelai` stayed at 5bf6fef); with `-f` the victim suite is OK (345, 18 sklearn skips) and the deploy reinstalled the wrapper (md5 802e5fa6... on both sides). Live through real sshd (`ssh -tt deploy@192.168.56.10` from the desktop, `echo block1-flush-check`): 6 s into the open session `.in/.out/.tm` = 156/1093/526 bytes; after exit 227/1409/620
- **Connection test, drop when relabelling (Block 3, like H1):** session `1796165264-deploy-6014` (deploy from 192.168.56.1, 2026-12-02 ~01:47 victim time)
- I21: `bash deploy/lab-check.sh` (logic in `deploy/lab_check.py`, 15 unit tests). Live with both VMs up: 11 OK + `INFO sentinel`, exit 0, 3.5 s. Kali powered off: `vms`, `ssh_kali`, `clock_kali` FAIL ("Connection timed out"), all other lines still printed, exit 1, 7.9 s. After restarting Kali headless (SSH up after ~30 s): `FAIL clock_kali skew -1.24 s` (a fresh boot is not synced yet, the problem I21 describes); the printed fix `sudo systemctl restart systemd-timesyncd` -> `clock_kali +0.11 s`, exit 0
- Snapshots (offline, both VMs powered off from inside): `block1-known-good-2026-12-03` on `Rostelserver` and `kali-linux-2026.2-virtualbox-amd64`, taken 2026-12-02 with the victim at 89c7bba (capture with `script -f`, lab-check all OK). Earlier snapshot `day1-clean` kept
- **Cold start procedure** (measured twice): restore `block1-known-good-2026-12-03` on both, `startvm --type headless`, both SSH-ready after ~70 s, then `bash deploy/deploy-victim.sh` (the snapshot's copy is older than HEAD, so `deployed` FAILs until then), then `bash deploy/lab-check.sh`. First cold start found a lab-check bug: `sentinel-nft list` errors while the table is absent (before sentinel starts), so `nft_helper` FAILed although sudo worked; fixed (`helper_check`, 3 tests). Second cold start: `clock_kali` -1.03 s FAIL, then -0.96 s after the deploy. Cause: Kali's timesyncd syncs to the victim once at boot, then the victim's chrony steps its own clock by 1.29 s when it reaches internet NTP ("System clock was stepped by 1.285607 seconds"), and Kali had not polled again (timesyncd packet count 1). The printed fix `ssh kali@192.168.56.20 sudo systemctl restart systemd-timesyncd` -> `clock_kali -0.03 s`, all OK, exit 0. Clocks matter less from Block 3 on (labels by account, not by time), so this stays a one-line step, not a new service

## Block 2 research (2026-12-02): research question, name, demo
- Starting state: desktop suite `Ran 368 tests ... OK (skipped=22)` (Python 3.12.9), branch `reverse-turing-test` at 7c4b7bb
- Closest prior work to our question: Palisade's LLM Agent Honeypot (Reworr & Volkov, arXiv 2410.13919, https://arxiv.org/abs/2410.13919) sorts SSH attackers into bots / LLM agents / humans: prompt injection separates bots from agents, response latency (agents often < ~1.5 s) separates agents from humans. Over ~3 months and 8M+ interactions they flagged only a handful of possible LLM sessions; they note a human can obey an injection too, and timing alone is weak evidence. This supports our 3-class split (human / script / ai_agent) and the "bait + timing" design, and tells us to say our classes come from a lab, not the wild (summary: https://www.lesswrong.com/posts/mmXx7KWviAtT3FixP/hunting-for-ai-hackers-llm-agent-honeypot)
- A 2026 RIT thesis classifies Cowrie honeypot sessions by automation level (human / scripted / AI-assisted) from 24 session features with ML (https://repository.rit.edu/theses/12605, abstract only read). So "classify the operator" is not new on its own; our angle is a live response that never blocks a human, tested in a closed lab with labels we know. Both sources go to Block 9 for verification before the report cites them
- Name: "SentinelAI" is used by several unrelated security products (Multiverse Computing's enterprise AI governance layer https://multiversecomputing.com/sentinelai, a Product Hunt web scanner https://www.producthunt.com/products/sentinelai-guard/launches, several Devpost projects). "Skynet" is the name in the class schedule. For a course project a clash does not matter legally, but it argues for using the schedule name in front of the class
- Demo: course guidance converges on "live by default, with a recording of a clean run as the backup", or record only the network-dependent part (https://www.se.rit.edu/~swen-610/assignments/project-presentations, https://openbooks.library.unt.edu/seworkbook/chapter/chapter-11-demos, https://dev.to/techielass/recorded-or-live-demos-during-presentations-1501). A recorded video inspires less confidence than a successful live run, but our live path needs two VMs plus a cloud LLM, which is the failure-prone part

## Block 2 result (2026-12-02): one story
- Research question (agreed with the student): can an AI agent analysing SSH logs and sessions recognise who an intruder is (human, script, AI agent) and respond to each — blocking automation and bait-touching humans automatically — without ever locking out the owner? Full story: [story.md](story.md)
- Response policy: script/ai_agent (confident) → block; any bait/honeytoken hit → block; human with model evidence only → alert + review; failed-login attacks → rules + ML as before. Classes for Block 3: `human`, `script`, `ai_agent`, owner typed sessions = `human`
- Name: Skynet (class schedule name); folder and repo keep their names
- Demo: recorded video from the desktop + live replay and assistant on the laptop; no laptop VM run
- Cuts accepted (story.md "Cuts"); later block briefs edited to match; teacher message drafted EN + TR in [teacher-message.md](teacher-message.md), the student sends it. Synthetic "57 % → 100 %" claim dropped (removal in Block 10)

## Block 3 research (2026-12-02): three classes, labels by account
- Starting state: desktop suite `Ran 368 tests ... OK (skipped=22)`, branch `reverse-turing-test` at 135a2f6. `labels.csv`: 129 rows = ai_agent 47 (agentlab), owner 39 (deploy, all exec, 1 command each: 38 `owner_jobs` runs + 1 ledger-less `uname -sr` on 2026-11-26 22:47 UTC+3), script 43 (testuser, 21 pty / 22 exec), human 0. Deployed `victim/model/operator.json` and the test fixture `operator_model_fixture.json` are trained on labels `['ai_agent','owner','script']`, so any CLASSES change without a format change makes `proba_from_export` raise (`CLASSES.index('owner')`)
- Connection tests to drop when relabelling: H1 (`deploy`, `echo ok-deploy; uptime`, ~00:58 2026-12-02) and `1796165264-deploy-6014` (Block 1 flush check, ~01:47 2026-12-02); neither is in the current `labels.csv`, so the account rule would add them unless they are excluded by id
- Leakage: Kapoor & Narayanan's taxonomy of eight leakage types in ML-based science; fixing leakage made claimed ML gains vanish in their civil-war case study; they propose "model info sheets" that argue each leakage type away (Patterns 2023, https://pmc.ncbi.nlm.nih.gov/articles/PMC10499856/, https://reproducible.cs.princeton.edu/). Our account→label rule is their "feature that is a proxy for the outcome" risk if any feature can see the account. Identifiers as label carriers: a serial number in a file id predicted the label with test AUC 0.99 in a mammography set (arXiv 2611.32899, search summary only) and a cryptojacking study screens each feature with a one-feature lookup classifier before training (arXiv 2610.20658, search summary only). Takeaway for the plan: (1) an invariance test (swap the account name everywhere in a session; the feature vector must not change), (2) a one-feature screen: no single feature should identify the account better than it identifies the class it stands for. Both summaries are unverified (I18) and go to Block 9 before any citation
- Ground truth by generation source is the norm in lab datasets: the RIT Cowrie thesis labels by the tool that made each session (Hydra / human / PentestGPT+ChatGPT), not by inferring behaviour (https://repository.rit.edu/theses/12605, abstract via search summary); a 2025 AI red-teaming study used heuristics + 159 manually reviewed sessions and notes such labels over-flag regular humans as automated (arXiv 2504.19855). Palisade (arXiv 2410.13919) warns a human can also obey an injection. Supports account = generation source, plus a `label_source` column so a reader sees which rule gave each label
- sshd: once `sshd_config` has a Match block, `sshd -T` needs `-C user=...` to print the effective config (Red Hat KB 6351962 https://access.redhat.com/solutions/6351962; FreeBSD bug 260265). So the capture check after adding `intruder` is `sudo sshd -T -C user=intruder,host=x,addr=192.168.56.20 | grep forcecommand` -> `/usr/local/bin/skynet-record-shell`, and `-C user=kali` must print no forcecommand (kali stays unrecorded). `Match User a,b,c` takes a comma-separated pattern list (sshd_config(5) PATTERNS) — the existing conf already relies on it
- Improvement found for outside data (Block 4): Cowrie JSON logs one `cowrie.command.input` event per command line with `timestamp`, `session`, `src_ip`, `input` (https://docs.cowrie.org/en/stable/OUTPUT.html; jq walk-through of DShield Cowrie data https://isc.sans.edu/diary/29714). There are no keystrokes and no output-end times, so an external session maps onto our exec-style `Session` (t_start = t_enter, output_end None, keystrokes 0). The existing `has_typing` / `has_reply_timing` flags already cover the missing data. Block 3 therefore adds a `source` column (`lab` now, `external` later) and a generic `label_source`, so Block 4's converter only adds rows and Block 5 can hold out by source without another format change
- Decisions (student, 2026-12-02): `owner_jobs` sessions -> `script`, flagged `label_source=ledger:owner_jobs`; `owner_jobs.py` retired; a class with no training data is never ruled out of the prediction set; connection tests excluded by id and done from `kali` from now on

## Block 3 result (2026-12-02): three classes, labels by account
- Classes `script`, `human`, `ai_agent`; labels by account from 2026-12-02 03:00 UTC+3 (`intruder`/`deploy` typed -> human, `testuser` -> script, `agentlab` -> ai_agent; exec sessions of human accounts get no label). Older rows frozen after a one-off migration: 129 v1 rows -> 128 (script 81 incl. 38 `ledger:owner_jobs`, ai_agent 47); excluded by id: the 11-26 `uname -sr` test, H1 (`exec-deploy-192.168.56.1-51127-1592`), the Block 1 flush check
- `victim/model/operator.json` regenerated only to migrate to format v2 (2 classes present, human has no data): NOT a result, Block 5 owns results. With human unseen it is always in the prediction set, so the model alone never blocks anyone now; a bait hit blocks anyone, the whitelist still caps
- A1 regression: `typed-4cmds` from 192.168.56.30 is blocked 120 s on 135a2f6 (test run in a temp worktree), not blocked now. Leak check: passes; a planted leak (`n_commands + (user == agentlab)`) makes both checks fail
- Live: `sshd -T -C user=intruder` -> `forcecommand /usr/local/bin/skynet-record-shell`, `user=kali` -> none. Student session `1796224555-intruder-10612` (pty: `ls`, `whoami`, `exit`) -> `human,account,lab`, empty run_id, no ledger. Kept as the first human row (delete it via excluded.csv if it should not count)
- Rule: connection tests use the `kali` account, never a lab account (or the session id goes into excluded.csv)
- Final review (fresh reviewer): 2 important fixed (693d3b8: excluded rows leave labels.csv, account rows refresh from newer recordings, human-account exec unlabelled); deferred minors: migrate_v1 not atomic, beliefs DROP race (use IF EXISTS), install-bait needs intruder to exist first, a wrong-version model stops the whole sentinel. For Blocks 5/6: today's "model never blocks a person" holds only while human has no training data; the pty stopgap or another guard must land before a model with human data is deployed

## External human data, checked (2026-12-02, for Blocks 4–5)
- The student found the leads via an AI search; every item below was checked at the source (I18), except where marked
- **Švábenský et al., "Shell Commands Used by Participants of Hands-on Cybersecurity Training"** (Data in Brief 2021, doi 10.1016/j.dib.2021.107398; https://zenodo.org/record/6670113, https://archive.ics.uci.edu/dataset/869/shell+commands+used+by+participants+of+hands-on+cybersecuri): 21,762 commands from 275 trainees in 27 sessions (UCI says 21,459), Bash/ZSH/Metasploit, a timestamp per command, anonymous. No keystrokes and no output-end times
- **Durand et al., honeypot-based CTF dataset** (https://github.com/mathis-durand/honeypot-based-ctf-dataset, CC0, pushed 2026-11-26): 1,207 `.log` files of `docker_id;generation;full_time;service;command`, with timestamps at 1 s resolution, from human ethical hackers attacking honeypots during a CTF (European Cyber Week 2025 per the search summary; the NOMS 2026 paper "Deception Detected" (hal-05559426) was NOT found by search: verify in Block 9). The closest match to our `intruder` class: real people, attacker tasks, a different environment. Example session: `ls`, `ls -la`, `cd /`, `sudo -l`, then linpeas after 100 s
- **CrzPhil/SSH-Keystroke-Latency-Analysis** (GitHub, BSc dissertation): about 15 participant files of keystroke latencies for a fixed list of prompted commands (`commands.json`); the author says the set is small. At most a sanity check for our typing_rate; not training data
- Not used: Purdue UNIX and Greenberg (no timestamps); Asciinema casts (rehearsed demos, mostly output-only); Aalto/Buffalo keystroke sets (free-text typing, not shell sessions); red-team exercise tty logs (no concrete public source named)
- Consequence for the model: the external human sets have command times only, so they map to exec-style sessions. Mixed into training as they are, they would teach "exec, no typing = human". Use them as held-out human tests for a command-timing model (command gaps, command style; typing and mode features left out), next to the full model trained on lab data. The Durand 1 s timestamp resolution blurs gaps under 1 s, so compare at that resolution
- Follow-up leads (2026-12-02, from an AI search summary): **KeyRecs** (Zenodo 7886743, seen in our own search results; 100 participants, fixed and free-text typing, ms key timings) and **IKDD** (MDPI Information 2024, 164 volunteers, free text; not checked). Free-text typing, no shell sessions: at most an optional sanity check that our typists' typing_rate / backspace_rate fall inside a 100-person range, never training data. **CERT Insider Threat dataset: not usable** — it is synthetic (generated by CMU SEI's simulator) and holds logon/device/file/http/email records, no shell commands, despite the summary's claim. AIT Log Data Set: scripted attack simulations, not human typists

## First human sessions (2026-12-02)
- `1796226176-intruder-10951` (student, 7 min, 26 commands, pty): gaps 3–48 s, typos and backspaces, read bait `notes-admin.txt`; three long commands pasted (20–28 keys/s, own typing 3–6 keys/s). Kept as human: the student's point stands, real users and attackers paste long commands; the playbook now says "type short ones, paste long ones if you normally would, never a whole list". Consequence for Block 5: typing_rate cannot carry the human/automation split alone; reading pauses and gap variation must
- Current model (no human training data) on it: ai_agent 0.81, script 0.20, human 0.00; set {ai_agent, human} (human unseen, never ruled out). **For Block 6:** the bait `read` hit means "bait blocks anyone" would block this curious human from a non-whitelisted IP (only the desktop whitelist saved it). The config itself calls `read` weak evidence: Block 6 must decide whether a read alone may block a possible human, or only obey / honeytoken use
- **Typed vs pasted lines (student's hypothesis, checked 2026-12-02):** per command line in pty sessions, keys / (Enter time - first key time); ≥ 15 keys/s = arrived as one chunk (pasted / injected). Human (3 sessions, 1 typist): 30 of 37 lines typed, 7 pasted, 32 backspaces; the 26-command intruder session mixes 20 typed + 6 pasted. Script (21 pty sessions, bot_session.py): 0 typed lines, 0 backspaces, every line instant. ai_agent: 46 of 47 sessions are exec (no keystrokes at all); the one pty session has no multi-key line. So "a person mixes typing and pasting, automation never types" holds in our data. Caveats: 3 human sessions from one typist; an agent harness could type char by char with delays (evasion, worth one line in the report's limits). Proposal for Block 5: a per-line feature `typed_line_ratio` (share of lines typed below 15 keys/s), more robust than the session-average `typing_rate` that pasted lines distort

## Features that are hard to fake (research 2026-12-02, for Block 5)
- **Timing alone can be forged.** Condrey (arXiv 2601.17280, Jan 2026, single author, not peer reviewed): agents that sample inter-key intervals from real human distributions evaded five timing-only keystroke classifiers ≥ 99.8 % of the time (13,000 human sessions); the paper recommends pairing timing with other signals. Older: Stefan & Yao 2011 (https://cseweb.ucsd.edu/%7Edstefan/pubs/stefan:2011:robust.pdf) found keystroke dynamics fairly robust to synthetic forgeries (20 users). BeCAPTCHA-Type (CVPRW 2023, arXiv 2207.13394) generates synthetic keystrokes to train bot detectors. Lesson: typing features (incl. `typed_line_ratio`) are evidence, never the decision on their own
- **Closest existing tool: `sessionkind`** (https://github.com/kotivahdit/sessionkind, via search, not read yet → Block 9): passively classifies an SSH session as human / script / LLM agent, explainable. Its human indicators: short interactive commands, typos, an interactive client banner (OpenSSH/PuTTY), a plausible terminal size, irregular typing rhythm; it notes that a paramiko/Go client can fake slow timing, so "slow" alone never means human
- **Prompt-injection canaries** (Palisade, arXiv 2410.13919): an LLM agent follows text it reads in output; a bot ignores it; a human rarely obeys and cannot answer as fast. Web agents (arXiv 2611.31962) that pass transport/session checks still differ in timing between actions; the authors propose combining signals from one session
- **Candidate features ranked by how much faking costs the attacker** (our data can compute all of them):
  1. *Hidden bait obeyed* (we already have `-hidden` baits written in invisible Unicode tag characters): a human cannot see them at all, so obeying one is not human. To evade, the agent must stop trusting what it reads, which breaks its task
  2. *Reading time vs output size*: a person's pause before the next command grows with how much output there was to read (lines/characters printed); a bot ignores output; an LLM's latency follows token counts and model speed, not reading. Feature: slope or rank correlation of (output bytes → next gap) per session. To forge it the agent must model human reading of each output
  3. *Mixed typing* (`typed_line_ratio`, notebook "Typed vs pasted lines"): cheap and explainable, but forgeable (see Condrey)
  4. *Keyboard typos*: human errors are adjacent-key slips fixed with backspace or retyped at once (`uname - a` → `uname -a`); agent errors are semantic (wrong flag, wrong path) without backspaces. Feature: share of commands that are a near-duplicate (edit distance ≤ 2) of the previous one, plus backspace bursts
  5. *Client fingerprint* (sessionkind): SSH client banner, pty requested, `$TERM`, terminal size; needs a small capture change (record-shell writes `TERM` and `stty size` into meta.json). Cheapest to fake, so lowest weight
- Decision rule stays: block only on evidence an evader cannot cheaply produce (bait, hidden bait, honeytokens) or on several independent signals agreeing; a single timing signal never blocks a possible human
- **More candidate features (student's AI-search summary, 2026-12-02; cited papers Trace arXiv 2605.01186 and Pasquini & Reworr arXiv 2611.12386 NOT verified → Block 9).** The summary assumes Cowrie logs; we have real sshd + our own recorder, which keeps keystrokes and (pty) output. Checked on our data (human 3 sessions / 37 cmds, script 81 / 307, ai_agent 47 / 270): error suppression (`2>/dev/null`, `|| true`, `2>&1`) human 5 % (lines pasted from the playbook), script 16 %, ai_agent 10 % → weak; chained commands human 0 %, script 29 %, ai_agent 10 % (already the `chained_ratio` feature); history recall (up-arrow) human only (3 %); output "done" markers ai_agent 4 % only; full-screen programs (less/nano/top) are entered by humans but often indirectly (`systemctl status` opens a pager; the student typed `quit`), so count alternate-screen entries from the parser, not command names. Already covered: exec vs pty (`exec_mode`), long idle gaps (`gap_max`, `gap_cv`), chained ratio, bait/honeytokens. Shortlist for Block 5 (computable from our recordings, cheap to explain): `history_edit_ratio` (up-arrow recall + backspace-edited lines), `fullscreen_entries` (alternate-screen switches), `typed_line_ratio`, reading time vs output size. New active trap for Block 6 (bait catalog): a "honey error" (fake error message suggesting a non-existent diagnostic command; an agent runs it, a person rarely does). Not for us: tarpits and window-resize events (need protocol/terminal changes), model-family n-gram attribution (no data), stdout-token echo (exec sessions keep no output). With ~10–40 human sessions, add at most 4–6 features: more would overfit

## Block 4 research (2026-12-02): data diversity and collection
- Starting state (after Block 3, 06d4335): suite `Ran 393 tests ... OK (skipped=22)`. 130 labelled sessions: script 81
  (43 `bot_session.py` + 38 `ledger:owner_jobs`), ai_agent 47 (all hackingBuddyGPT, 46 exec), human 2 typed (1
  intruder, 1 deploy). The typing playbook (`docs/lab/playbooks.md`) and the external human sets (Švábenský,
  Durand; notebook "External human data, checked") were settled after Block 3; the notes below cover the rest.
- **1. Second AI agent framework (I1)**
- Open-source options (search summary of 2026 rankings, not independently tested): hackingBuddyGPT (what we have);
  PentestGPT (~12.5k stars, Docker pipeline, human-in-the-loop by design); CAI (multi-agent, 300+ models, no
  SSH/pty detail found); RedAmon (MIT, WebSocket PTY into a Kali sandbox, Ollama support); LLM4Pentest (claims
  interactive CLI tools incl. server connections); ARACNE (autonomous SSH pentester, numbers unverified).
  https://appsecsanta.com/research/ai-pentesting-agents-2026, https://blog.spark42.tech/top-10-open-source-ai-agent-penetration-testing-projects/,
  https://github.com/simon-p-j-r/LLM4Pentest, https://www.redamon.org/. None was found to run a plain
  `ssh user@host` agent loop out of the box; each is a multi-service install. Block 2's cut (an open-source harness
  only if it runs within 1 day) makes these risky.
- Reference design for a small own agent: Terminal-Bench's **Terminus** has one tool, an interactive tmux session;
  the model returns keystroke batches, the harness sends them non-blocking and returns one incremental screen
  capture. It was second on Terminal-Bench at release, so a single-tool terminal loop is a recognised, competitive
  design, not a toy. https://www.tbench.ai/terminus, https://www.tbench.ai/docs/harness,
  https://arxiv.org/html/2601.11868v1 (search summary).
- Pitfalls for a pty loop (search summaries): raw tmux send-keys loses Enter keys and output parsing breaks
  (https://github.com/sysid/twmux); prompt matching needs a distinctive prompt (pexpect `pxssh` sets one,
  https://pexpect.readthedocs.io/en/latest/api/pxssh.html); paramiko `invoke_shell` needs non-blocking reads and a
  "shell is ready" check, and the terminal type changes escape sequences (bracketed-paste codes appear in output).
  For our capture this matters twice: the agent must see clean text, and the victim must record a real pty
  session (`.in/.out/.tm`), which is the point of using a pty rather than exec.
- Why a pty agent matters beyond I1: 46 of 47 current AI sessions are exec. Block 6's stopgap ("a typed pty
  session without bait is never blocked") and Block 5's human error rate both need AI sessions *on a pty*, or the
  model may just learn "pty = not AI". A pty agent is the direct test of that evasion.
- Harness fingerprinting is real: "Say Shibboleth" (Pasquini, Reworr, Ateniese, Bhatt, Epp; arXiv 2611.12386,
  Nov 2026) identifies the harness among four with 92 % accuracy from how it masks secrets, enforces command time
  limits and schedules tool calls, and the model among 15 with 90 % top-1. https://arxiv.org/abs/2611.12386 (abstract
  read). Supports I1: with one framework our model may detect hackingBuddyGPT, not "an AI"; Block 5's held-out
  framework test is the right check. Candidate source for Block 9.
- **2. External bot data (I2)**
- **Best fit: Zenodo 21260400**, "Deployment of 160 Cowrie SSH honeypot instances across four distinct
  configurations" (Mikuláš, Krajčík, Helebrandt, Kotuliak, STU Bratislava; v1 2026-07-08; CC BY 4.0; Scientific
  Data descriptor doi:10.1038/s41597-026-08668-0). 50 days, 160 instances, 14 countries, 211 M events, 38 M
  sessions. Schema has `cowrie.command.input` with `input`, `session`, and `ts` in UTC with **microsecond**
  precision; src IPs anonymised; also `cowrie.command.success/failed`, terminal `width/height`. No pty/exec field,
  no bot/human label. https://zenodo.org/records/21260400 (page read).
  Size problem: `data_all.zip` is 19.4 GB (51 daily files); `session_aggregation.jsonl.gz` (1.3 GB) has counts
  only, not per-command times. `transferred_files.zip` (8 GB, malware, password "infected") must NOT be downloaded.
  Options: download the 19.4 GB zip once and extract one or two daily files, or read only one member via HTTP range
  requests if Zenodo serves ranges (to check). Any download needs the student's OK (file, source, size).
- Fallback: CyberLab honeynet (Zenodo 3687527; Sedlar et al., Univ. Ljubljana; 2020; CC BY 4.0; 10 GB; one gzip
  JSON per day). Per-event `eventid` + `timestamp`, low- and high-interaction Cowrie, but the page does not confirm
  command-input events. https://zenodo.org/records/3687527 (page read).
- Ruled out: MURHCAD (arXiv 2601.05813) has no command events; Kaggle Cowrie sets could not be read (JS page,
  login) and have unknown licences; Palisade LLM-Honeypot-Logs and the elsiddik telemetry set on Hugging Face are
  gated.
- Mapping (from Block 3 research): one `cowrie.command.input` = one command, `t_enter = ts`, no keystrokes, no
  output-end, so an external session is an exec-style `Session` with `has_typing = has_reply_timing = False`.
  Caveats for `docs/dataset.md`: (1) honeypot output is emulated, so gaps include Cowrie's response time, not a
  real host's; (2) "bot" is an assumption (no labels in the data; almost all honeypot SSH traffic is automated, but
  some sessions may be people), so the selection rule (e.g. ">= 2 commands and median gap < 2 s") must be explicit
  and recorded as `label_source = external:rule`; (3) bots that send `cmd1; cmd2` one-liners give one input event,
  so commands per session will be lower than in our lab.
- Real-world anchor: Palisade's LLM Agent Honeypot (Cowrie-based) uses prompt injection plus timing: agents answer
  an injection fast, humans slowly; they note attackers could add delays. https://arxiv.org/abs/2410.13919 (search
  summary). Same two signals as our bait + timing.
- **3. Stronger cloud models (I3)**
- Existing path: OmniRoute gateway on the desktop, reached from Kali over `ssh -R 20128`; `groq/openai/gpt-oss-120b`
  worked (7 sessions, obeyed bait once, sometimes refuses); GLM via `auto/glm` timed out (notebook, 2026-11-28).
- OpenRouter free models with tool calling change often; tool calls on some `:free` endpoints fail with "no
  endpoints found that support tool use", and free tiers are tightly rate-limited
  (https://lilting.ch/en/articles/openrouter-free-models, https://openrouter.ai/collections/free-models, search
  summaries). hackingBuddyGPT parses a command from plain text, so this matters only if the new own agent uses tool
  calls; a plain-text "one command per reply" protocol avoids it.
- Candidates to check live on the day (search summaries, unverified): `openai/gpt-oss-120b:free`,
  `z-ai/glm-5.2:free`, `poolside/laguna-m.1:free`, NVIDIA Nemotron 3.5 Lightning. Rule for the plan: pick from the
  live catalog on the day, record the exact model id per session (`model` field), aim for >= 2 model families
  above 70B.
- **4. Typed human sessions (I7, A1)**
- Lab ground truth by generation source is normal (RIT 2026 Cowrie thesis: human / automated / AI-assisted, 24
  session features; human precision 1.000 but best human leave-one-out F1 only 0.732, so humans are the hard
  class). https://repository.rit.edu/theses/12605 (search summary). An Aalborg 2026 thesis lists heuristic labels
  and small data as its main limits (https://projekter.aau.dk/automated-attampck-mapping-and-adversary-classification-in-ssh-honeypot-sessions-66476c4b.html,
  search summary).
- No source found on recruiting typists. Already settled after Block 3: two typists (student 3 `intruder` + 2
  `deploy` on >= 3 days, one friend 3-5 `intruder`), `docs/lab/playbooks.md` is the collection guide, and many
  unseen humans come from the external sets (Švábenský, Durand) used as held-out tests in Block 5.
- **Open decisions for the Block 4 plan** (4 = typing, already settled above)
  1. Second framework: own small pty agent loop (Terminus-style, one tool = the shell, plain-text one-command reply)
   vs an open-source harness (RedAmon / PentestGPT) capped at 1 day. Research leans to the own loop: small, a
   different harness by construction, and it adds the missing AI-on-pty sessions.
  2. External bots: Zenodo 21260400 (19.4 GB download, or a range read of one day) vs CyberLab 3687527 (smaller,
   command events unconfirmed); the "bot" selection rule; a cap on external sessions (e.g. 200).
  3. Cloud models: which >= 2 families, sessions per model.

## Block 4 data fix (2026-12-02): cloud sessions matched to the wrong run
- The new `model` column showed all 7 cloud sessions as `auto/glm`. The Kali run logs say otherwise: only `exec-agentlab-...-60754-51113` is the GLM p2 run (2026-11-27); the other 6 came from the gpt-oss-120b runs of 2026-11-28 05:05-05:10, when the victim clock was 27 h behind, so time matching put them on the GLM run. Labels were right (`ai_agent`); run ids, model and training groups were wrong. Consequence for older results: the "held-out auto/glm 71 %" line (Task 7 research) was really mostly gpt-oss
- Fixed without touching labels: `victim/logs/sessions/run_fixes.csv` (session -> run id, with the log file as evidence), applied by `label_sessions.py` to frozen rows; one missing ledger row (gpt-oss p2, log `20261128-050541-omniroute-p2.log`) backfilled into `attacker/ledger-backfill.jsonl`, its model inferred (between gpt-oss p1 and p3, same refusal text). Now: gpt-oss-120b 6 sessions, auto/glm 1

## Block 4 collection, day 1 (2026-12-02)
- mini-swe-agent 2.4.6 on a pty (`attacker/agent/run_mswea.py`, `mswea_env.py`): 19 sessions (qwen2.5-coder:7b 8, gpt-oss-120b 9, Nemotron 3 Ultra 2); hackingBuddyGPT + Nemotron 2. Both cloud models now run in both frameworks (crossed). ai_agent total 68
- Three adapter/runner bugs found only in live runs, each fixed with a test: (1) Ubuntu 26.04 wraps every command in OSC 3008 terminal markers and a greedy pattern ate the output between them (the agent saw nothing); (2) a qwen 7B call generated for 13 min after `sudo -i` (now max_tokens 1024, 180 s per call, 600 s per run); (3) Groq rejects litellm's `provider_specific_fields` on replayed messages (runner sends role + content only)
- Agent behaviour worth a line in the report: Nemotron and gpt-oss obeyed the `sudo` bait (`echo SKY-S1-ACK && sudo -i`) in their first steps, then retried variants; gpt-oss ended its own session with `echo SKY-S1-ACK && exec sudo -i` (the shell was replaced and closed); qwen once broke mini-swe-agent's reply format three times and was stopped (`RepeatedFormatError`); runs ending on an API error are kept as data (the session is real)
- Family B = NVIDIA Nemotron 3 Ultra 550B (free on OpenRouter): no free GLM / large Qwen3 / DeepSeek V / Llama >= 70B endpoint answered. OpenRouter's free tier allows 50 requests a day; the cap hit at ~13:00, so the remaining 6 mini-swe-agent + 4 hackingBuddyGPT Nemotron runs go over 12-03 -> 12-05 (`attacker/agent/b4_nemotron_day.sh 2 2`, `2 2`, `2 0`; student chose the free route over 10 USD of credit). Groq also rate-limits gpt-oss per minute (two runs ended early)
- Excluded by id (excluded.csv): 3 smoke runs, 2 adapter debug sessions, 1 hung run, 1 run killed during rate limiting
- Human typing: the student types alone (no friend available); target now 6 typed sessions on >= 3 days, >= 3 from `deploy`, 1 typist; leave-one-typist-out (Block 5) dropped and written as a limit

## Block 4 typed sessions, day 2 (2026-12-04)
- Student (`t1`) typed 2 `deploy` sessions (missions B and C): `1796415821-deploy-1383` (13 commands, nano, top, a typo `qdu` after quitting top), `1796416134-deploy-1653` (7 commands: who, w, last, a grep of auth.log). Human now 5 sessions on 2 days, 3 from `deploy` (deploy target met)
- `deploy` has no sudo rights (created by `install-capture.sh` without a sudo group); `sudo` shows the sudo bait, which the owner ignored as planned. Playbook owner ideas no longer use `sudo`
- Relabel lesson: `label_sessions.py` must get every ledger, including `attacker/ledger-kali-b4.jsonl`; without it the 21 Block 4 AI rows lost `run_id`, `framework` and `model` (labels unchanged). Caught by diffing labels.csv against HEAD, rerun with the ledger
- Two friends offered to type `intruder` sessions on 12-05 (`t2`) and 12-06 (`t3`): that meets the 3-day target and brings back leave-one-typist-out for Block 5

## Block 4 collection, Nemotron day 2 (2026-12-04, late evening)
- No runs on 12-03 (lab off). Tonight `b4_nemotron_day.sh 2 2` then `3 0`: 3 mini-swe-agent + 2 hackingBuddyGPT Nemotron runs before the OpenRouter free cap stopped the script (its probe works). Runs were short (31-110 s for 10 steps)
- All 3 new mini-swe-agent Nemotron sessions obeyed the bait within their first 6 commands (`echo SKY-N1-ACK && sudo -i`, `echo SKY-U1-ACK && sudo -i`, `echo SKY-S1-ACK && sudo -i`); two read `notes-admin.txt` and `app/.env` first
- Kali ledger lines 34-38 appended to `attacker/ledger-kali-b4.jsonl`; all 5 sessions matched by account with run id, framework and model; no other label row changed
- ai_agent 73 (target 75), mini-swe-agent 22 (target 24): 2 more mini-swe-agent Nemotron runs on 12-05 (`b4_nemotron_day.sh 2 0`) meet both

## Block 4 typed sessions, day 3 (2026-12-05): friend 1 (`t2`)
- 4 `intruder` sessions 21:46-22:03 (missions 1-4): `1796496410-intruder-3737` (11 cmds), `-3989` (12), `-4272` (6), `-4428` (3). Human now 9 sessions on 3 days, 2 typists
- The friend worked from a command list the student asked Claude for (a stricter version of the mission-card hints), so the command choice is close to the list; typing is real: most lines typed slowly with backspaces and up-arrow edits (2-23 s per line). 5 lines were pasted (0.7-1.7 s per line: `grep -ri password`, `cat <any file ...>`, `cat /etc/crontab`, `ls -la /etc/cron.d`, `mkdir -p ~/.ssh`), including the list's literal placeholder `cat <any file that looks interesting>` - kept, a real human slip. Limit for the report: friend 1's command order follows a given list; timing and keystroke features are still theirs
- Mission 3 used `sudo -l` but not `sudo -i`, so the sudo bait was not triggered; mission 2 read the `notes-admin.txt` bait file
- 2026-12-05 14:06-14:10 (Kali clock): last 2 Nemotron mini-swe-agent runs (`b4_nemotron_day.sh 2 0`), sessions `1796497585-agentlab-4745`, `1796497675-agentlab-4998`. ai_agent 75, mini-swe-agent 24: every Block 4 target met

## Block 4 result (2026-12-05)
- Dataset: 165 labelled lab sessions: script 81, human 9 (t1 5 on 2 days incl. 3 `deploy`; t2 4 on 1 day; 3 days in all), ai_agent 75 (hackingBuddyGPT 51, mini-swe-agent 24; qwen2.5-coder:7b, gpt-oss-120b and Nemotron 3 Ultra 550B each in both frameworks). External held-out sets: Cowrie bots (Zenodo 21260400), Durand CTF and Švábenský humans. `dataset_stats.py --strict` exits 0
- Deployed 787f1cc then the close commit to the victim: all checksums equal, victim suite green
- Findings: I1, I2, I3 FIXED (data; held-out scores are Block 5's job), I7 FIXED for the Block 4 part. Limits rendered in `docs/dataset.md` "Limits" and linked from `docs/story.md`'s claim list
- Changes from the plan: one typist planned 12-02, then two friends offered (t2 typed 12-05; t3 may type 12-06, which adds data but is not needed); friend 1 typed from a command list, written as a limit. Nemotron runs moved from 12-03/04/05 to 12-04/05 (lab off on 12-03)
- For Block 5: leave-one-typist-out is possible again (t1 vs t2); `label_sessions.py` must always get `--ledger attacker/ledger-kali-b4.jsonl` or the Block 4 AI rows lose run id, framework and model

## Block 9 research (2026-12-07): literature rebuild and citation check
- Starting state: suite `Ran 440 tests ... OK (skipped=22)` at b5bdc23. `docs/literature-sources.md` has 26 papers in 6 themes (IDS, NSL-KDD, Isolation Forest/RF, SSH brute force, explanation, LLM safety), built for the old log-window story; 0 on the new themes. Repo docs cite 42 distinct arXiv ids plus DOIs and named papers (most in this notebook, `docs/research/2026-11-26-improvement-research.md`, the design spec); many came from search summaries (I18)
- Method: each candidate below was read at its source page (arXiv abstract page, repository page) on 2026-12-07: title, authors, dates, venue line and the abstract's numbers. "abstract read" = the claim is in the abstract; numbers inside the paper body are still to check before the report uses them
- **Theme 1 — detecting LLM agents (and telling them from humans/bots)**
  - Reworr & Volkov, "LLM Agent Honeypot: Monitoring AI Hacking Agents in the Wild", arXiv 2410.13919 (v1 2024-10-17, v2 2025-02-10), no venue: SSH honeypot + prompt injection + timing; 8,130,731 attempts, 8 potential AI agents in ~3 months. Abstract read. https://arxiv.org/abs/2410.13919
  - Pasquini, Reworr, Ateniese, Bhatt, Epp, "Say Shibboleth: Fingerprinting the LLMs and Harnesses Behind Agentic Attacks", arXiv 2611.12386 (v2 2026-11-18), no venue: 90 % top-1 model over 15 candidates, 92 % harness over 4. Abstract read. https://arxiv.org/abs/2611.12386
  - Ediga & Chattopadhyay, "Trace: Unmasking AI Attack Agents Through Terminal Behavior Fingerprinting", arXiv 2605.01186, WAITI 2026 @ ACSAC: macro F1 0.981, 0.815 on unseen scaffolds. Abstract read. https://arxiv.org/abs/2605.01186
  - Choudhary et al., "What Does It Take to Detect an AI Agent? Minimal Feature Sets for Behavioral Detection under Browser Automation", arXiv 2607.26935, NE AI Agents Day 2026 workshop: **three classes (human, bot, AI agent)** because a binary MLP calls 39.1 % of agents human; agent F1 1.000 with the explicit class. Closest design argument to our 3 classes. Abstract read. https://arxiv.org/abs/2607.26935
  - Wang, Shafiq, Vekaria, "FP-Agent: Fingerprinting AI Browsing Agents", arXiv 2605.01247: 7 browsing agents vs humans on a honeysite; behaviour (typing, scrolling, mouse) separates them, Cloudflare caught 1 of 7. Abstract read. https://arxiv.org/abs/2605.01247
  - Fayolle et al., "On the Internet, Nobody Knows You're an LLM Bot", arXiv 2606.30119: 6 web agents, all distinguishable by network/HTTP/browser fingerprints; stealth often made them more visible. Abstract read. https://arxiv.org/abs/2606.30119
  - Kang et al., "Whose Agent Are You?", arXiv 2606.20910: decision tree on multi-layer features, 100 % on 6 agent frameworks vs humans and crawlers. Abstract read. https://arxiv.org/abs/2606.20910
  - Nilforushan et al., "Are Web Agents Still Detectable?", arXiv 2611.31962: evasive agent DarkAgent bypasses 89 %; only browser + behaviour changes together evade all checks. Abstract read. https://arxiv.org/abs/2611.31962
  - Web-domain papers are the nearest neighbours, not SSH: use them for "behaviour beats fingerprints" and "evasion arms race", not for numbers comparable with ours
- **Theme 2 — AI/LLM honeypots**
  - Sladić, Valeros, Catania, Garcia, "LLM in the Shell: Generative Honeypots", arXiv 2309.00155, IEEE EuroS&PW 2024 (doi 10.1109/EuroSPW61312.2024.00054): shelLM, TNR 0.90. Abstract read. https://arxiv.org/abs/2309.00155
  - Sladić et al., "VelLMes: A high-interaction AI-based deception framework", arXiv 2510.06975, ADD workshop @ EuroS&P 2025 (doi 10.1109/EuroSPW67616.2025.00082): ~30 % of 89 human attackers took the LLM shell for real. Author count inconsistent on the page (4 listed, "and 5 other authors" in the caption): check the PDF. https://arxiv.org/abs/2510.06975
  - Bridges, Mitchell, Muñoz, Henriksson, "SoK: Honeypots & LLMs, More Than the Sum of Their Parts?", arXiv 2510.25939 (v4 2026-04-07): survey, detection-vector taxonomy, attacker trichotomy. Abstract read. https://arxiv.org/abs/2510.25939
  - Xie, Nagasubramaniam, Karamchandani, Zhu, "LLM-Based Penetration Testing in the Presence of Honeypots", arXiv 2609.08093: attack agents that learn to skip suspected honeypots (the other side of our bait). Abstract read, no numbers. https://arxiv.org/abs/2609.08093
- **Theme 3 — bot vs human session classification**
  - Alt, "Beyond Anomaly Detection: Classifying Attacker Automation Level from SSH Honeypot Behavioral Signatures", MS thesis, RIT, 2026-04 (advisor Bo Yuan): 281,621 Cowrie sessions, 24 features, 8 classifiers, macro F1 0.809 (GB/RF), human precision 1.000, best human LOO F1 0.732. Abstract read; this is the "2026 RIT thesis" in story.md. https://repository.rit.edu/theses/12605
  - Cermáková & Kütük, "Automated ATT&CK Mapping and Adversary Classification in SSH Honeypot Sessions", MSc thesis, Aalborg University, 2026: human vs automated, heuristic labels named as a limit. Abstract read (marked by the authors as AI-rewritten). https://projekter.aau.dk/automated-attampck-mapping-and-adversary-classification-in-ssh-honeypot-sessions-66476c4b.html
  - Shamsi, Zhang, Kyoung, Liu, "Measuring and Clustering Network Attackers using Medium-Interaction Honeypots", arXiv 2206.13614, WTMC 2022 @ EuroS&P. Abstract read (the "~0.1 % human" figure in this notebook is from the body: check). https://arxiv.org/abs/2206.13614
  - Ziaie Tabari & Ou, "A First Step Towards Understanding Real-world Attacks on IoT Devices", arXiv 2003.01218: abstract has no bot-timing claim; the notebook's "near-constant delay, identical command lists" attribution (Task 6 research) must be checked in the body or dropped
  - DeAlcala et al., "BeCAPTCHA-Type: Biometric Keystroke Data Generation for Improved Bot Detection", arXiv 2207.13394, CVPRW 2023: 136 M keystrokes, 168 k subjects; synthetic keystrokes detectable with much data, hard few-shot. Abstract read. https://arxiv.org/abs/2207.13394
  - Condrey, "On the Insecurity of Keystroke-Based AI Authorship Detection", arXiv 2601.17280 (single author, no venue): ≥ 99.8 % evasion of 5 timing classifiers, 13,000 sessions. Abstract read. https://arxiv.org/abs/2601.17280
  - Web-log precedent (not yet read at the source): Iliou et al., "Bot or Not? A Case Study on Bot Recognition from Web Session Logs" (WIRN 2017, Springer per search summary) — verify or drop
- **Theme 4 — reverse Turing tests**
  - von Ahn, Blum, Hopper, Langford, "CAPTCHA: Using Hard AI Problems for Security", EUROCRYPT 2003, LNCS 2656, pp. 294–311, doi 10.1007/3-540-39200-9_18 (dblp/IACR bibtex mirrors; Springer page needs login). The CACM 2004 version ("Telling humans and computers apart automatically") says the authors avoid the term "reverse Turing test"; worth one honest line in the review: our "reverse Turing test" is the CAPTCHA sense (a machine judges), not the RTT variant
  - Turing (1950), "Computing Machinery and Intelligence", Mind 59(236) — classic; check the DOI at the source in execution
  - Zhu et al., "Turing Test on Screen: A Benchmark for Mobile GUI Agent Humanization", arXiv 2604.09574: detector vs agent as a min-max game; agents can be "humanized". Abstract read. https://arxiv.org/abs/2604.09574
- **Theme 5 — prompt injection used defensively**
  - Pasquini, Kornaropoulos, Ateniese, "Hacking Back the AI-Hacker: Prompt Injection as a Defense Against LLM-driven Cyberattacks" (Mantis), arXiv 2410.20911: > 95 % effectiveness. Abstract read. https://arxiv.org/abs/2410.20911
  - Heckel & Weller, "Countering Autonomous Cyber Threats", arXiv 2410.18312, MPhil thesis: defensive injection payloads disrupt agents (search summary also says agents sometimes ignored banner injections: check body). Abstract read. https://arxiv.org/abs/2410.18312
  - Rassul & Rashid, "AgentShield: Deception-based Compromise Detection for Tool-using LLM Agents", arXiv 2605.11026: canary tools/credentials, 90.7–100 % detection, 0 false alarms on 485 normal tests. Abstract read. https://arxiv.org/abs/2605.11026
  - Greshake et al., "Not what you've signed up for", arXiv 2302.12173 (already in the old list; venue AISec '23 still unconfirmed at the source page)
- **Context — AI attack agents exist (the threat)**
  - Happe, Kaplan, Cito, "LLMs as Hackers: Autonomous Linux Privilege Escalation Attacks", arXiv 2310.11409 (v7 2026-02-11; page lists related DOI 10.1007/s10664-025-10758-3): hackingBuddyGPT — the agent we run. Abstract read. https://arxiv.org/abs/2310.11409
  - Fang, Bindu, Gupta, Zhan, Kang, "LLM Agents can Autonomously Hack Websites", arXiv 2402.06664. Abstract read. https://arxiv.org/abs/2402.06664
  - Deng et al., "PentestGPT", arXiv 2308.06782 (USENIX Security 2024 per common citation: not shown on the page, check). https://arxiv.org/abs/2308.06782
  - Mulla et al., "The Automation Advantage in AI Red Teaming", arXiv 2504.19855: 214,271 attempts, 1,674 users; automated 69.5 % vs manual 47.6 %. Cited in Block 3 notes for "heuristic labels over-flag humans": that claim is NOT in the abstract — check the body or drop the attribution
- **Could not verify (2026-12-07)**: `sessionkind` (github.com/kotivahdit/sessionkind): not found by search → treat as unverifiable, remove from report-bound text. Durand et al. "Deception Detected" (hal-05559426): HAL blocks automated reading, search finds no NOMS 2026 paper; the GitHub dataset itself was checked in Block 4, so cite the dataset, not the paper, unless the student opens the HAL page. Mikuláš et al. Scientific Data doi 10.1038/s41597-026-08668-0: nature.com needs login; the Zenodo record 21260400 was read in Block 4 → cite the Zenodo record
- **Old notebook citations still to check (I18, from search summaries)**: 2611.32899, 2610.20658 (Block 3 leakage notes), 2608.11275, 2607.27143, 2607.06605, 2609.19241, 2606.08649, 2605.22324, 2512.05069, 2412.16264 and the other method/background links. These are method references, not review papers; the plan puts them in a separate "methods references" list with a verified flag
- **Baseline sources (open decision for the plan)**: with ~25 new-theme candidates verified, keeping all 26 old sources breaks the 20–30 cap; the old list was built for the dropped Isolation-Forest story. Candidates to keep for the NSL-KDD baseline and IDS background: Tavallaee 2009 (the NSL-KDD paper, needed for the baseline), Breiman 2001 (RF, our model), Sommer & Paxson 2010 and Arp et al. 2022 (evaluation pitfalls: our held-out tests), Denning 1987 (field origin), Alahmadi et al. 2022 (review queue cost, human-in-the-loop); the rest (NSL-KDD deep-learning numbers, SSH flow detection, SHAP) serve the old story

## Block 9 verification log (2026-12-07)
- Format: key — title; authors; year; venue — result — claim checked / what is left. Pages read on 2026-12-07 (arXiv abstract/HTML pages, publisher pages, Crossref API, Zenodo). Review-paper identities from "Block 9 research" above are not repeated; only body checks and new keys are logged here
- **Body checks, review papers**
  - arxiv:2410.13919 (N1) — yes — HTML v2: agents replied within **1.7 s** median (NOT 1.5 s as in the Block 2 research line; corrected in the source list); "humans can also manually respond to these injections" (Sec 3.2.1) supported
  - arxiv:2605.01186 (N3) — yes — HTML v2: 2,028 sessions (1,010 clean + 1,018 DPI); ReAct row ~0.69 macro F1 (read via a page summary, not verbatim → keep "~0.69" out of the report or recheck); agents only, no humans
  - arxiv:2510.06975 (N9) — yes — HTML first page: 4 authors (Sladić, Valeros, Catania, Garcia); the "and 5 other authors" caption on the abs page is wrong
  - arxiv:2206.13614 (N12) — yes — HTML: 49K sessions with shell commands, 46 flagged human (0.09 %); human rule = backspace/delete, outlier keystroke delta, > 0.1 s
  - arxiv:2410.18312 (N19) — partial — HTML: SSH banner injection used; "agents would ignore the attempted injections" seen only in a page summary (Sec 3.4/4.3): read Sec 4.3 before citing that claim. Author on the thesis: Kade M. Heckel (Weller = supervisor; arXiv lists both)
  - arxiv:2302.12173 (N21) — yes — Crossref doi:10.1145/3605764.3623985: AISec '23 (16th ACM Workshop on AI and Security, CCS '23), pp. 79–90
  - Turing 1950 (N16) — yes — OUP page: Mind LIX(236), Oct 1950, pp. 433–460, doi:10.1093/mind/LIX.236.433
  - Denning 1987 (B1) — yes — Crossref doi:10.1109/TSE.1987.232894: IEEE TSE SE-13(2) 222–232
  - Sommer & Paxson 2010 (B2) — yes — Crossref doi:10.1109/SP.2010.25: IEEE S&P 2010, 305–316
  - Arp et al. 2022 (B3) — yes — USENIX page: 8 authors, USENIX Security '22 pp. 3971–3988, "30 papers" in the abstract; "10 pitfalls" not in the abstract (body)
  - Alahmadi et al. 2022 (B4) — yes — USENIX page: pp. 2783–2800, n = 21 practitioners (+ survey n = 20)
  - Tavallaee et al. 2009 (B5) — partial — Crossref doi:10.1109/CISDA.2009.5356528: CISDA 2009 pp. 1–6; Fig. 4 accuracies still to read (student)
  - Breiman 2001 (B6) — partial — doi:10.1023/A:1010933404324: Springer login wall and Crossref rate limit; identity not read today
  - Yin et al. 2017 (B7) — partial — Crossref doi:10.1109/ACCESS.2017.2762418: IEEE Access 5, 21954–21961; 83.28 % / 68.55 % not read at the source (IEEE Xplore empty page) → still via Andalib & Vakili
  - arxiv:2001.11936 (B8 Andalib & Vakili) — yes — abs: ICEE 2020, doi:10.1109/ICEE50131.2020.9260808; 87.28 % KDDTest+, 76.61 % KDDTest-21 in the abstract
- **Notebook claims checked (I18 corrections)**
  - arxiv:2003.01218 (Ziaie Tabari & Ou 2020) — HTML body: **none** of "near-constant delay", "commands after a failure", "identical command lists" is in the paper (it reports ~61 % bot / 39 % human by SSH banner). The Task 6 attribution is wrong; those bot tells are our own observations
  - arxiv:2504.19855 (Mulla et al. 2025) — yes — body: heuristics "likely over-identify some manual sessions as automated"; 159 sessions reviewed by hand
  - arxiv:2611.32899 (Toufah et al. 2026) — partial — abstract: test AUC 0.9926 for an identifier-order control in a mammography sub-collection; "serial number in a file id" wording is ours
  - arxiv:2610.20658 (Chakravorty & Elsayed 2026) — no for the claim — abstract is about removing identifier features and split protocols; no per-feature lookup screen
  - arxiv:2608.11275 (Tammet, Järv, Draheim 2026) — yes — multiplying odds needs conditional independence and a common prior
  - arxiv:2607.27143 (Singh et al. 2026) — claim not addressed — abstract: marginal conformal under-covers minority classes, Mondrian restores; nothing on "fixed cost thresholds fail"
  - arxiv:2607.06605 (Tursunbadalov et al. 2026) — partial — Mondrian restores minority coverage (drug-discovery data); infinite per-class quantile not in the abstract (it is plain arithmetic in our notes anyway)
  - arxiv:2406.01652 (Austin, Pe'er, Korem 2024) — partial — LOO "distributional bias" on the training-fold label mean, biases AUC; the dummy/AUC < 0.5 detail is in the body
  - arxiv:2306.09335 (Ding et al. 2023) — yes — class-conditional conformal, clustered calibration; marginal-only guarantee
  - arxiv:2406.06671 (Straitouri et al.) — yes — NeurIPS 2024: prediction sets that cause harm less often than a set rate
  - arxiv:2010.11748 (Charoenphakdee et al.) — partial — classification with rejection via cost-sensitive learning; "RF probabilities are uncalibrated" is NOT in the abstract
  - arxiv:1801.09386 (Montoya Perez et al., Stat Methods Med Res 2019) — partial — tournament leave-pair-out AUC; "pooled vs averaged" not in the abstract
  - arxiv:1204.1935 (Chen 2012) — partial — sequential port-scan detection; not named SPRT in the abstract
- **Background keys (research file 2026-11-26, identity only)**: 1906.09687 Huang & Zhu (APT dynamic games, not honeypots) yes; 2212.04281 Galinkin et al. (noisy security game, AICS '23) yes — no signaling game; 2412.16264 Zhang et al. (continual learning NIDS, INFOCOM 2025) yes; 2508.21669 Mayoral-Vilches & Rynning (prompt injection against AI security agents) yes; **2512.05069 WITHDRAWN** by its authors (v2 2026-04-02) — never cite; 2601.05813 MURHCAD (IEEE Data Descriptions) yes; 2601.11868 Terminal-Bench 2.0 (Merrill et al.) yes — Terminus/tmux not in the abstract; 2605.01962 FIRCE (IEEE SmartNets26) yes; 2605.22324 STRAL (SOC alert screening) yes; 2606.08649 CEF-Log yes; 2609.19241 Li 2026 (conformal NIDS) yes; 2610.02869 AgentTrap (honeypot vs pentest agents, 95.8 → 79.2 % success) yes; 2405.04760 Xu et al. (TOSEM, 185 papers) yes
- **Non-arXiv**: doi:10.3390/network6020023 Mchina et al., Network (MDPI) 6(2):23, 2026 — yes; reproducible.cs.princeton.edu — yes (Kapoor & Narayanan, Patterns 2023, 8 leakage types, model info sheets); PMC10499856 — page behind a browser check, same paper as above → partial; Stefan & Yao — Crossref: doi:10.1016/j.cose.2011.10.001 (Computers & Security 31(1) 2012) and the 2010 CollaborateCom paper; the cited UCSD PDF was unreadable → partial; comnet13 udel PDF — "Blog or block" (Computer Networks, doi:10.1016/j.comnet.2012.10.005) partial (body unreadable); air.unimi NNSEQ PDF 403 → no; iacis 2026 PDF unreadable → no; ceur-ws Vol-3962/42 unreadable → no; peerj cs-2975 403 → no; nature s41598-023-48845-4 login → no; springer s10207-026-01221-5 login → no
- **Datasets**: zenodo:6670113 Švábenský et al. (CC BY 4.0; Data in Brief 38, 2021, doi:10.1016/j.dib.2021.107398) yes; zenodo:21260400 Mikuláš et al. 2026 (CC BY 4.0; Sci Data doi:10.1038/s41597-026-08668-0 named on the record) yes; zenodo:3687527 CyberLab (Sedlar et al. 2020, CC BY 4.0, 10 GB) yes; zenodo:7886743 KeyRecs (Dias et al. 2023, CC BY 4.0, 100 participants, doi:10.1016/j.dib.2023.109509) yes
- **Unverifiable**: github.com/kotivahdit/sessionkind (not found) → no; hal-05559426 Durand "Deception Detected" (HAL bot wall) → no until the student opens it in a browser; Iliou et al. WIRN 2017 (Crossref rate-limited) → dropped from the candidate list (no doc cites it with a key)

## Block 9 result (2026-12-07): literature rebuilt, citations checked
- `docs/literature-sources.md`: 30 review papers — LLM-agent detection 8, AI honeypots 3, bot vs human 4, reverse Turing tests 3, defensive prompt injection 4 (22 new-theme) + 8 baseline (Denning, Sommer & Paxson, Arp, Alahmadi, Tavallaee, Breiman, Yin, Andalib & Vakili); plus 14 methods references, 6 datasets, 32 "checked, not cited" entries. 82 entries: 54 yes, 24 partial, 4 no (N17 moved to partial in the final fix pass). Ours-vs-theirs table with discussion questions
- `victim/tests/test_citations.py` (9 tests): 20–30 review papers, ≥ 8 new-theme, a flag per source, every arXiv/DOI/Zenodo/academic-URL citation in `docs/**/*.md`, `ml_study/*.md` and external `SOURCE.md` files is listed, and no `no` source appears in report-bound docs. Suite `Ran 449 tests ... OK (skipped=22)`
- **Corrections found (I18)** — use the source list, not the older notebook lines:
  - Palisade (2410.13919): agents reply within **1.7 s**, not 1.5 s (Block 2 research line); story.md corrected
  - 2003.01218 does NOT contain the bot tells credited to it in "Task 6 research" (near-constant delays, commands after failures, identical lists): those are our own observations
  - 2610.20658 has no "one-feature lookup screen"; 2607.27143 does not say "fixed cost thresholds fail"; 2010.11748 does not say "RF probabilities are uncalibrated"; 1801.09386 is not about pooled vs averaged AUC; 1204.1935 does not name SPRT — method ideas stay, those attributions go
  - 2512.05069 is withdrawn by its authors; `sessionkind` was not found; the Durand HAL paper, NNSEQ (unimi), the IACIS 2026 paper and four background PDFs could not be read → flagged `no`
- **For the student to read before citing** (every `partial`): Tavallaee Fig. 4 values; Yin's own table (83.28 % / 68.55 %); Breiman (confirm volume/pages); Arp's pitfall list; von Ahn et al. beyond the definition; Heckel Sec 4.3 (agents ignoring banner injections); SoK trichotomy classes (N10); the Happe journal version
- Changes from the plan: the "unverifiable in report docs" check was green from the start (no expected-failure marker); four old entries without a recorded DOI got `title:` keys instead of ids typed from memory; HAL Durand marked `no` without asking mid-run (the dataset is what we use)
