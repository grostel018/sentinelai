"""
selfcheck.py — after a block, check that it really worked.

    r = SelfCheck(responder, conn).verify(ip, blocked_at)    # call ~30 s after the block
    r.ok   # the IP is in the firewall set AND nothing new came from it after blocked_at + grace

"Nothing new" = no auth/web event and no recorded command START from that IP in
(blocked_at + grace, blocked_at + window_s]. Our nft drop rule runs before conntrack accepts
established traffic, so a working block also freezes an SSH session that was already open; a command
started after the block therefore means the block failed. Command END lines written after the block
(a command killed by the disconnect) are not counted (lab notebook, Task 10 research).
"""

import time
from dataclasses import dataclass


@dataclass(frozen=True)
class CheckResult:
    ip: str
    ok: bool
    in_set: bool
    new_events: int
    detail: str


class SelfCheck:
    def __init__(self, responder, conn, clock=time.time, grace=5.0):
        self.responder = responder
        self.conn = conn
        self.clock = clock
        self.grace = grace

    def verify(self, ip, blocked_at, window_s=30.0):
        live = self.responder.blocked()
        in_set = live is not None and any(b.get("ip") == ip for b in live)
        lo, hi = blocked_at + self.grace, blocked_at + window_s
        events = self.conn.execute(
            "SELECT COUNT(*) FROM events WHERE src_ip = ? AND ts_epoch > ? AND ts_epoch <= ?", (ip, lo, hi)).fetchone()[0]
        commands = self.conn.execute(
            "SELECT COUNT(*) FROM commands c JOIN sessions s ON s.session_id = c.session_id "
            "WHERE s.src_ip = ? AND s.started_epoch + c.t_start > ? AND s.started_epoch + c.t_start <= ?",
            (ip, lo, hi)).fetchone()[0]
        new = events + commands
        parts = []
        if live is None:
            parts.append("could not read the firewall")
        elif not in_set:
            parts.append("dry run: not in the firewall set" if self.responder.cfg.get("dry_run")
                         else f"{ip} is NOT in the firewall set")
        else:
            parts.append(f"{ip} is in the firewall set")
        parts.append(f"{events} event(s) and {commands} command(s) after the block" if new
                     else f"quiet for {window_s - self.grace:.0f}s after the block")
        return CheckResult(ip, in_set and new == 0, in_set, new, "; ".join(parts))
