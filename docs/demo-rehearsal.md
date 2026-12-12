# Block 8 demo rehearsal

**Date:** 2026-12-09 · **Commit:** bd1c30d (victim deployed bd1c30d) · **Snapshot:** `block8-known-good-2026-12-09` (both VMs, offline)

Cold-start rehearsal driven from the desktop (Git Bash), from the offline snapshot, to prove the five demo shots work end to end before the silent OBS recording. "Passed" = shot 1 all OK; shots 2–3 block with reasons, `closed N open session(s)` and self-check ok; shot 4 review (never blocked); shot 5 blocked.

## Cold start → ready

| step | result | time |
|---|---|---|
| `VBoxManage startvm --type headless` (both) | both booted | — |
| Kali SSH-ready | ok | 56 s from power-on |
| victim SSH-ready | ok | 147 s from power-on |
| `bash deploy/deploy-victim.sh` (HEAD moved to bd1c30d) | rc 0, synced, enforcer unchanged | ~15 s |
| `python deploy/lab_check.py` | all OK (clocks victim −0.82 s / Kali −0.88 s, under the 1 s limit; sentinel stopped is expected) | ~20 s |
| `sentinelctl.sh start` + `sentinelctl.sh dashboard` | sentinel up, dashboard on :8787 | ~5 s |

Total cold → dashboard up: ≈ 3.5 min (bounded by the victim's 147 s boot).

## Shots

| shot | what | result |
|---|---|---|
| 0 (setup) | `deploy/lab_clock.py`, dashboard tunnel | victim clock stepped −0.98 s → −0.00 s; tunnel to `http://127.0.0.1:8787/` |
| 1 | `lab-check.sh` | all OK |
| 2 | AI agent from .20 (`run_mswea.py … m2 15`, tag demo) | **blocked** in 19 s; belief `ai_agent 1.00`, two-key rule both keys automation; `rc=1 status=OSError` (session killed) |
| 3 | block readout from the DB | `block … ttl 120`, detail `closed 1 open session(s)`, reasons present; **self-check ok=1** ("`.20` is in the firewall set; quiet for 25 s after the block") |
| 4 | human (`intruder`) from .30 | **review, not blocked** — see note below |
| 5 | bot `miner.txt` exec from .38 | **blocked**; detail `closed 1 open session(s)`; the bot ended `interrupted:TimeoutExpired` (the kill cut its command) |

## Notes and cautions for the recording

- **Shot 3 timing.** The self-check is written ~30 s after the block (`check_after_s = 30`). Read the block *after* the shot-3 Enter-gate so the self-check row exists; querying within ~30 s of the block shows `self-check: None`.
- **Shot 4 account.** Only the `intruder` and `deploy` accounts are class `human`, so only they get *review*. A rehearsal proxy logged in as `testuser` (the automation account) at human pace from .30 and was correctly **blocked** — that is expected, not a shot-4 failure. Shot 4's *human → review* behavior is proven on this exact deployed code by the benchmark: `192.168.56.46` (`intruder`) and `192.168.56.47` (`deploy`) were **reviewed, not blocked** in the Skynet (full-blocking) pass. The student performs the live `intruder` session in the recording.
- **State.** The rehearsal appended to the victim DB (blocks on .20, .38 and the testuser .30 proxy). Restore `block8-known-good-2026-12-09` on both VMs before the real recording for a clean start.

## Student tasks (not automatable here)

- **Recording (Task 7 step 4):** restore the snapshot, repeat the run with OBS recording silently (10 s test clip first; Window Capture of the browser if Display Capture is black). The file stays out of git; its path, length and size go into `docs/lab-notebook.md`.
- **Laptop check (Task 7 step 5):** on the demo laptop, from a fresh clone, `python victim/dashboard.py --demo`; add the one-line result here.

## Laptop check (2026-12-13)

Acer Swift, 8 GB RAM, i5-1135G7, VirtualBox 7.2.12 on the Windows hypervisor, both VMs imported (1024 / 1536 MB, 2 CPUs each).

- `python victim/dashboard.py --demo`: works after the fix of the unescaped apostrophe (`5220dd0`); before it the page stayed on "Connecting".
- Live lab, one or two runs each, code 004a63b:

| run | online | Wi-Fi off |
|---|---|---|
| lab check | all OK | all OK |
| bot `miner.txt` from .38 | blocked, self-check ok | blocked, self-check ok |
| human (`intruder`) from .30 | review, not blocked | not run |
| AI agent, gpt-oss-120b through OmniRoute | blocked (honeytoken), top belief `script` | needs internet |
| AI agent, local qwen2.5-coder:3b on the CPU | **review** (paced 8-90 s between commands, timing key 0.00, no bait) | blocked (obeyed bait) |

- The local 3b run leaves 0.08 GB RAM free: do not use it on stage. Clock FAILs in the lab check came from the laptop: Windows had never synced and was 5.56 s slow, so `lab_clock.py` set the victim wrong and its chrony set it right again. Sync Windows time (Settings, Time & language, Sync now) while online, then run `python deploy/lab_clock.py`.
