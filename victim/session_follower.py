"""
session_follower.py — watch the SSH recording directory and act on each source IP's window as it grows.

    f = SessionFollower(rec_dir, conn, model, catalog, cfg["operator"], responder, selfcheck, whitelist)
    f.poll()     # call every second or so; returns [(window_id, Decision)] for actions taken now

Each poll, every recording whose files changed (st_mtime_ns + size, and anything modified in the last
2 s, because two writes within the timestamp granularity look unchanged) is parsed again, and:
  1. it is checked against sshd's logins (db.find_login on user, client IP and port, Block 6 P3): a
     recording with no matching login is stored with verified = 0 and is never acted on (rule 6),
  2. bait hits, the belief after every command (operator_model.belief_timeline), the timing key after every
     command (timing_timeline) and the two-key candidate set (operator_model.explain_set) are computed, and
     response_policy.decide gives the session's own decision; all of it is stored (db.store_session),
  3. the verified sessions of each source IP that changed are cut into windows by inactivity gap
     (ip_windows, ip_window_gap_s), each window's commands are merged into one stream (merge_window) and
     assessed the same way; exit / logout do not count as evidence (evidence_commands),
  4. block / review are acted on ONCE per window: the actions table remembers what was done (window_id),
     so a re-read, a reconnect, a second poll or a restart never blocks twice. Windows whose last command is
     older than act_window_s are stored but never acted on (a restart re-reads old recordings),
  5. check_after_s after each block, SelfCheck.verify records whether it worked (selfchecks table), and
     expiry_window_s after the block expired, SelfCheck.verify_expiry records whether the address came back
     (block_effects table; real blocks only, not dry runs).
The dashboard only reads these tables.
"""

import glob
import os
import time
from dataclasses import replace

import db
from bait import session_hits
from operator_model import belief_timeline, timing_timeline
from response_policy import decide
from sessions import RECORDING_PARTS, Session, load_recording

SETTLE_S = 2.0


def _signature(meta_path):
    base = meta_path[: -len(".meta.json")]
    sig = []
    for ext in RECORDING_PARTS:
        try:
            st = os.stat(base + ext)
            sig.append((st.st_mtime_ns, st.st_size))
        except OSError:
            sig.append(None)
    return tuple(sig)


EVIDENCE_SKIP = frozenset({"exit", "logout"})       # leaving the shell is not evidence of anything (A6)


def evidence_commands(s):
    """Commands that count as post-auth evidence for rule 4: every command except exit / logout."""
    return sum(1 for c in s.commands if (c.text.split() or [""])[0] not in EVIDENCE_SKIP)


def verified(conn, s):
    """True if sshd logged a login for this recording's user, client IP and port (db.find_login window)."""
    return db.find_login(conn, s.user, s.src_ip, s.src_port, s.started_epoch) is not None


def _last_activity(s):
    t = 0.0
    for c in s.commands:
        for v in (c.t_start, c.output_end):
            if v is not None:
                t = max(t, v)
    return s.started_epoch + t


def ip_windows(sessions, gap_s):
    """Sessionization by inactivity gap, per source IP (self-review audit 4, A4): sessions of one IP, oldest
    first, stay in one window while the next one starts at most gap_s after the window's last activity.
    Returns [[Session, ...], ...]: windows ordered by IP, then by start."""
    by_ip = {}
    for s in sorted(sessions, key=lambda x: (x.src_ip, x.started_epoch, x.session_id)):
        by_ip.setdefault(s.src_ip, []).append(s)
    out = []
    for group in by_ip.values():
        cur, last = [], None
        for s in group:
            if cur and s.started_epoch - last > gap_s + 1e-9:
                out.append(cur)
                cur, last = [], None
            cur.append(s)
            last = _last_activity(s) if last is None else max(last, _last_activity(s))
        out.append(cur)
    return out


def merge_window(group):
    """One Session for a window: every command in absolute start order, times from the first session's start,
    re-indexed from 0. A split connection merges back to its original command stream (absolute times kept).
    mode is pty if any session is; label None (a window has no ground truth)."""
    first = min(group, key=lambda s: s.started_epoch)
    t0 = first.started_epoch
    shift = lambda v, s: None if v is None else v + s.started_epoch - t0
    cmds = sorted(((s.started_epoch + c.t_start, k, c, s) for k, s in enumerate(group) for c in s.commands),
                  key=lambda x: (x[0], x[1], x[2].index))
    merged = tuple(replace(c, index=i, t_start=shift(c.t_start, s), t_enter=shift(c.t_enter, s),
                           output_end=shift(c.output_end, s)) for i, (_, _, c, s) in enumerate(cmds))
    return Session(session_id=f"win-{first.src_ip}-{int(t0)}", user=first.user, src_ip=first.src_ip,
                   src_port=first.src_port, started_epoch=t0,
                   mode="pty" if any(s.mode == "pty" for s in group) else "exec", commands=merged, label=None)


class SessionFollower:
    def __init__(self, session_dir, conn, model, catalog, operator_cfg, responder, selfcheck, whitelist=(),
                 clock=time.time, act_window_s=600.0, check_after_s=30.0, expiry_window_s=60.0):
        self.dir = session_dir
        self.conn = conn
        self.model = model
        self.catalog = catalog
        self.cfg = operator_cfg
        self.responder = responder
        self.selfcheck = selfcheck
        self.whitelist = set(whitelist)
        self.clock = clock
        self.act_window_s = act_window_s
        self.check_after_s = check_after_s
        self.expiry_window_s = expiry_window_s
        self._expiry = []                               # (action_id, ip, blocked_at, ttl) awaiting the expiry check
        self.gap_s = float(operator_cfg.get("policy", {}).get("ip_window_gap_s", 600))
        self._sig = {}
        self._sessions = {}                             # meta path -> (Session, verified) as last parsed
        self._acted = db.window_actions(conn)           # window_id -> {decisions already taken}
        self._pending = []                              # (action_id, ip, blocked_at) awaiting a self-check

    def _changed(self):
        settle_since = time.time() - SETTLE_S          # file times are real wall-clock times
        for meta in sorted(glob.glob(os.path.join(self.dir, "*.meta.json"))):
            sig = _signature(meta)
            fresh = any(x and x[0] / 1e9 >= settle_since for x in sig)
            if sig != self._sig.get(meta) or fresh:
                self._sig[meta] = sig
                yield meta

    def _assess(self, s, is_verified=True):
        hits = session_hits(s, self.catalog)
        beliefs = belief_timeline(s, self.model)
        timing = timing_timeline(s, self.model)
        sets = [self.model.explain_set(b, pt) for b, pt in zip(beliefs, timing)]
        csets = [cs for cs, _ in sets]
        decision = decide(beliefs[-1], csets[-1], hits, s.src_ip, evidence_commands(s), self.whitelist, self.cfg,
                          verified=is_verified, set_reason=sets[-1][1])
        return hits, beliefs, timing, csets, decision

    def _act(self, window_id, ip, newest_sid, decision, now):
        done = self._acted.setdefault(window_id, set())
        reason = "; ".join(decision.reasons)
        if decision.action == "block" and not done & {"block", "block_failed"}:
            record = dict(self.responder.respond_operator(ip, decision.ttl, reason, newest_sid))
            record["window_id"] = window_id
            action_id = db.insert_action(self.conn, None, record, now)
            done.add("block")
            if record["decision"] == "block" and record["ok"] and not self.responder.cfg.get("dry_run"):
                self._pending.append((action_id, ip, now))
                self._expiry.append((action_id, ip, now, decision.ttl))
            return True
        if decision.action == "review" and not done:
            record = {"ip": ip, "decision": "review", "ttl": 0, "ok": True, "reason": reason,
                      "detail": None, "session_id": newest_sid, "window_id": window_id}
            db.insert_action(self.conn, None, record, now)
            done.add("review")
            return True
        return False

    def _windows(self, ip, now):
        """Re-assess every window of one source IP from its verified sessions; act on each at most once."""
        acted = []
        mine = [s for s, v in self._sessions.values() if v and s.src_ip == ip and s.commands]
        for group in ip_windows(mine, self.gap_s):
            merged = merge_window(group)
            wid = merged.session_id
            hits, beliefs, timing, csets, decision = self._assess(merged)
            db.store_window(self.conn, wid, ip, merged.started_epoch, _last_activity(merged), len(group),
                            evidence_commands(merged), beliefs, csets, timing, decision, now)
            self.conn.executemany("UPDATE sessions SET window_id = ? WHERE session_id = ?",
                                  [(wid, s.session_id) for s in group])
            self.conn.commit()
            newest = max(group, key=lambda s: (s.started_epoch, s.session_id))
            if now - _last_activity(merged) <= self.act_window_s and self._act(wid, ip, newest.session_id,
                                                                                decision, now):
                acted.append((wid, decision))
        return acted

    def _run_checks(self, now):
        due = [p for p in self._pending if now >= p[2] + self.check_after_s]
        self._pending = [p for p in self._pending if p not in due]
        for action_id, ip, blocked_at in due:
            db.insert_selfcheck(self.conn, action_id, self.selfcheck.verify(ip, blocked_at, self.check_after_s), now)
        due = [e for e in self._expiry if now >= e[2] + e[3] + self.expiry_window_s]
        self._expiry = [e for e in self._expiry if e not in due]
        for action_id, ip, blocked_at, ttl in due:
            db.insert_block_effect(self.conn, action_id,
                                   self.selfcheck.verify_expiry(ip, blocked_at, ttl, self.expiry_window_s), now)

    def _store(self, meta, s, v, now):
        hits, beliefs, timing, csets, decision = self._assess(s, v)
        db.store_session(self.conn, s, beliefs, csets, hits, decision, now, verified=v, p_timing=timing)
        self._sessions[meta] = (s, v)

    def poll(self):
        now = self.clock()
        ips = set()
        for meta in self._changed():
            s = load_recording(meta)
            if s is None or not s.session_id:
                continue
            v = verified(self.conn, s)
            self._store(meta, s, v, now)
            if v:
                ips.add(s.src_ip)
        # a login can be logged (or back-filled) after its recording was first read: look again
        for meta, (s, v) in list(self._sessions.items()):
            if not v and verified(self.conn, s):
                self._store(meta, s, True, now)
                ips.add(s.src_ip)
        acted = []
        for ip in sorted(ips):
            acted += self._windows(ip, now)
        self._run_checks(now)
        return acted
