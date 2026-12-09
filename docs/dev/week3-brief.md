# SentinelAI — Week 3 Brief (Parser, plus catch-up on Week 2)

**Why:** the pipeline is `log -> tailer -> parser -> db -> detector -> policy -> enforcer`. The detector (Week 4) needs `src_ip`, `user` and `timestamp` as separate fields. Today `log_watcher.py` only prints labelled raw lines. The parser turns text into structured events; every later week depends on it.

**Done so far:** lab + VMs, attack scripts, 3 labelled logs (`victim/logs/`), early `log_watcher.py` / `firewall_probe.py`, GitHub repo.
**Missed from Week 2:** `tailer.py` (inode tracking, survives logrotate), `db.py` (SQLite schema).

## Plan (~20h)
| Day | Work |
|---|---|
| 1 | `victim/tailer.py`: follow file, track inode, survive rotation |
| 2 | Tailer rotation test; define the event structure (timestamp, source, event type, user, src_ip, status) |
| 3 | `victim/parser.py` SSH: success, failure, invalid user. Capture an invalid-user line first (ssh as a fake user from Kali) |
| 4 | nginx: 200, 404, other (capture a 301/403). Tests for each |
| 5 | End-to-end: replay a saved log through tailer + parser, check events. Update lab notebook |

`db.py` moves to Week 4.

## Log format facts
- Timestamps are ISO8601 with offset: `2026-10-03T12:50:57.979+03:00`; auth events come from `sshd-session[pid]`.
- Failure signal is `Failed password for [invalid user] <user> from <ip> port <n> ssh2`, one per attempt. The PAM `authentication failure` line is logged too, so the parser ignores it to avoid double counting. Non-existent users also log `Invalid user <user> from <ip> port <n>`.
- Success: `Accepted password for <user> from <ip> port <n> ssh2`.
- nginx: combined access-log format (see `victim/logs/recon-01.log`).

## Done when
- Parser tests pass using real saved lines as fixtures (no invented lines).
- Replaying `ssh-bruteforce-01.log` yields correct failure/success events with IP and user.
- Replaying `benign-01.log` yields no failure events.
- Tailer survives a manual log rotation mid-run.
