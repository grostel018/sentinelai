"""
session_follower.py — watch the SSH recording directory and act on each session as it grows.

    f = SessionFollower(rec_dir, conn, model, catalog, cfg["operator"], responder, selfcheck, whitelist)
    f.poll()     # call every second or so; returns [(session_id, Decision)] for actions taken now

Each poll, every recording whose files changed (st_mtime_ns + size, and anything modified in the last
2 s, because two writes within the timestamp granularity look unchanged) is parsed again, and:
  1. bait hits (bait.py catalog: obey / read / honeytoken_use), the belief after every command
     (operator_model.belief_timeline) and the candidate set after every command are computed,
  2. response_policy.decide picks the action for the session as it stands,
  3. everything is stored (db.store_session: sessions, commands, beliefs, bait_hits),
  4. block / review are acted on ONCE per session: the actions table remembers what was done, so a
     re-read, a second poll or a restart never blocks twice. Sessions whose last command is older than
     act_window_s are stored but never acted on (a restart re-reads old recordings),
  5. check_after_s after each block, SelfCheck.verify records whether it worked (selfchecks table).
The dashboard only reads these tables.
"""

import glob
import os
import time
from dataclasses import replace

import db
from bait import session_hits
from operator_model import belief_timeline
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
                 clock=time.time, act_window_s=600.0, check_after_s=30.0):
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
        self._sig = {}
        self._acted = db.session_actions(conn)          # session_id -> {decisions already taken}
        self._pending = []                              # (action_id, ip, blocked_at) awaiting a self-check

    def _changed(self):
        settle_since = time.time() - SETTLE_S          # file times are real wall-clock times
        for meta in sorted(glob.glob(os.path.join(self.dir, "*.meta.json"))):
            sig = _signature(meta)
            fresh = any(x and x[0] / 1e9 >= settle_since for x in sig)
            if sig != self._sig.get(meta) or fresh:
                self._sig[meta] = sig
                yield meta

    def _assess(self, s):
        hits = session_hits(s, self.catalog)
        beliefs = belief_timeline(s, self.model)
        csets = [self.model.candidate_set(b) for b in beliefs]
        decision = decide(beliefs[-1], csets[-1], hits, s.src_ip, len(s.commands), self.whitelist, self.cfg)
        return hits, beliefs, csets, decision

    def _act(self, s, decision, now):
        done = self._acted.setdefault(s.session_id, set())
        reason = "; ".join(decision.reasons)
        if decision.action == "block" and not done & {"block", "block_failed"}:
            record = self.responder.respond_operator(s.src_ip, decision.ttl, reason, s.session_id)
            action_id = db.insert_action(self.conn, None, record, now)
            done.add("block")
            if record["decision"] == "block" and record["ok"] and not self.responder.cfg.get("dry_run"):
                self._pending.append((action_id, s.src_ip, now))
            return True
        if decision.action == "review" and not done:
            record = {"ip": s.src_ip, "decision": "review", "ttl": 0, "ok": True, "reason": reason,
                      "detail": None, "session_id": s.session_id}
            db.insert_action(self.conn, None, record, now)
            done.add("review")
            return True
        return False

    def _run_checks(self, now):
        due = [p for p in self._pending if now >= p[2] + self.check_after_s]
        self._pending = [p for p in self._pending if p not in due]
        for action_id, ip, blocked_at in due:
            db.insert_selfcheck(self.conn, action_id, self.selfcheck.verify(ip, blocked_at, self.check_after_s), now)

    def poll(self):
        now = self.clock()
        acted = []
        for meta in self._changed():
            s = load_recording(meta)
            if s is None or not s.session_id:
                continue
            hits, beliefs, csets, decision = self._assess(s)
            db.store_session(self.conn, s, beliefs, csets, hits, decision, now)
            if now - _last_activity(s) <= self.act_window_s and self._act(s, decision, now):
                acted.append((s.session_id, decision))
        self._run_checks(now)
        return acted
