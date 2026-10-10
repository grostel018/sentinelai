# ADR-001: Normalised event schema

**Status:** accepted · **Date:** 2026-10-10 · **Checklist item:** C12

## Context
SentinelAI reads two log formats: SSH authentication lines (journald style, ISO8601 timestamps, `sshd-session`) and nginx access-log lines. The detector needs the same few fields from both: when, who, from where, what happened.

## Decision
Every parser returns an immutable `Event` (see `victim/events.py`) with these fields:

| Field | Meaning |
|---|---|
| `ts` | Timezone-aware datetime. The `+03:00` offset is parsed, never assumed. |
| `source` | `ssh` or `nginx` |
| `event_type` | `ssh_auth_fail`, `ssh_invalid_user`, `ssh_login_ok`, `http_request` |
| `src_ip` | Remote IP address |
| `user` | Account name (SSH only) |
| `host` | Hostname from the log line (SSH only) |
| `method`, `path`, `status`, `user_agent` | HTTP fields (nginx only) |
| `raw` | The original line, kept for audit and tests |

Parsers return `None` for lines they do not recognise (cron, systemd and so on). They never raise on bad input.

## Why
- One shape lets the detector, the database and the replay tool treat both logs the same way.
- Timezone-aware timestamps keep sliding-window math correct.
- Keeping `raw` makes every alert traceable and lets tests compare against real lines.
- `ssh_auth_fail` is emitted only from `Failed password` lines. Each failed attempt also logs a PAM `authentication failure` line (same pid), so the parser ignores the PAM line; counting both would double every attempt.
- An attempt on a non-existent user logs `Invalid user` and `Failed password for invalid user`. These become `ssh_invalid_user` and `ssh_auth_fail`, so the detector must count threshold hits on `ssh_auth_fail` only and treat `ssh_invalid_user` as a separate signal.

## Consequences
- Adding a log source means adding a parser and event types, not changing the detector.
- HTTP status codes are not classified here (200, 404 and so on); the detector decides what counts as recon.
- `raw` is untrusted attacker-influenced text (usernames and paths come from the attacker). Anything that displays it must escape it.
