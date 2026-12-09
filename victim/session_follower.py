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
import sqlite3
import time
from dataclasses import replace

import db
from bait import session_hits
from operator_features import floor_times, session_features
from operator_model import belief_timeline, timing_timeline
from response_policy import decide
from sessions import RECORDING_PARTS, Session, load_recording

SETTLE_S = 2.0
MAX_ERRORS = 100            # newest unstorable recordings kept for diagnosis (the files are attacker-writable)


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


def owner_ok(meta_path, user, stat=os.stat, getpwnam=None):
    """True if the recording's meta file belongs to the user it claims (record-shell runs as that user and the
    directory is sticky, so nobody else can write a file owned by them; final review I2). Always True where
    there are no Unix users (the Windows desktop running the tests)."""
    if getpwnam is None:
        try:
            import pwd
        except ImportError:
            return True
        getpwnam = pwd.getpwnam
    try:
        return stat(meta_path).st_uid == getpwnam(user).pw_uid
    except (OSError, KeyError, TypeError):
        return False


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
                 clock=time.time, act_window_s=600.0, check_after_s=30.0, expiry_window_s=60.0, owner_ok=owner_ok):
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
        self.owner_ok = owner_ok
        self._sessions = {}                             # meta path -> (Session, verified) as last parsed
        self._acted = db.window_actions(conn)           # window_id -> {decisions already taken} (review)
        self._blocks = db.last_blocks(conn)             # ip -> (at_epoch, ttl) of the newest block attempt
        self._wid = db.session_windows(conn)            # session_id -> stable window id
        self._tl = {}                                   # cache key -> (start, mode, commands, beliefs, timing)
        self._pending = []                              # (action_id, ip, blocked_at) awaiting a self-check
        self.errors = []                                # (meta path, error) of recordings that could not be stored

    def _changed(self):
        settle_since = time.time() - SETTLE_S          # file times are real wall-clock times
        metas = sorted(glob.glob(os.path.join(self.dir, "*.meta.json")))
        for gone in self._sig.keys() - set(metas):      # recordings removed (cleanup/rotation): forget their
            del self._sig[gone]                         # signature so the map does not grow for the daemon's life
        for meta in metas:
            sig = _signature(meta)
            fresh = any(x and x[0] / 1e9 >= settle_since for x in sig)
            if sig != self._sig.get(meta) or fresh:
                self._sig[meta] = sig
                yield meta

    def _timelines(self, key, s):
        """belief_timeline and timing_timeline, scoring only the prefixes not seen before (final review I3): prefix
        k depends only on the session's mode and its first k commands, so an unchanged head is reused."""
        n = len(s.commands)
        if not n:
            return belief_timeline(s, self.model), timing_timeline(s, self.model)
        m, beliefs, timing = 0, [], []
        old = self._tl.get(key)
        if old and old[:2] == (s.started_epoch, s.mode):
            while m < min(n, len(old[2])) and old[2][m] == s.commands[m]:
                m += 1
            beliefs, timing = old[3][:m], old[4][:m]
        fs = floor_times(s, self.model.timing["time_resolution"])
        for k in range(m + 1, n + 1):
            beliefs.append(self.model.predict_proba(session_features(s, [], upto=k)))
            p = self.model.timing_proba(session_features(fs, [], upto=k))
            timing.append(p["script"] + p["ai_agent"])
        self._tl[key] = (s.started_epoch, s.mode, s.commands, beliefs, timing)
        return list(beliefs), list(timing)

    def _assess(self, s, is_verified=True, key=None):
        hits = session_hits(s, self.catalog)
        if key is None:
            beliefs, timing = belief_timeline(s, self.model), timing_timeline(s, self.model)
        else:
            beliefs, timing = self._timelines(key, s)
        sets = [self.model.explain_set(b, pt) for b, pt in zip(beliefs, timing)]
        csets = [cs for cs, _ in sets]
        decision = decide(beliefs[-1], csets[-1], hits, s.src_ip, evidence_commands(s), self.whitelist, self.cfg,
                          verified=is_verified, set_reason=sets[-1][1])
        return hits, beliefs, timing, csets, decision

    def _may_block(self, ip, merged, now):
        """No block attempt on ip yet, or the last one has expired AND the window has an evidence command that
        started after it expired (final review C1: a short block must not end the response for good)."""
        last = self._blocks.get(ip)
        if last is None:
            return True
        end = last[0] + last[1]
        return now >= end and any(merged.started_epoch + c.t_start > end and (c.text.split() or [""])[0]
                                  not in EVIDENCE_SKIP for c in merged.commands)

    def _act(self, window_id, ip, newest_sid, decision, now, merged):
        done = self._acted.setdefault(window_id, set())
        reason = "; ".join(decision.reasons)
        if decision.action == "block" and self._may_block(ip, merged, now):
            record = dict(self.responder.respond_operator(ip, decision.ttl, reason, newest_sid))
            record["window_id"] = window_id
            action_id = db.insert_action(self.conn, None, record, now)
            done.add("block")
            # a failed attempt holds nothing: retry after a short back-off, not after the full block time (bug 56)
            self._blocks[ip] = (now, db.FAILED_BLOCK_RETRY_S if record["decision"] == "block_failed"
                                else decision.ttl)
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

    def _window_id(self, group, merged):
        """A window keeps the id it was first given while sessions join it, even one that started earlier (final
        review I1); two windows joined by a new session keep the older id, the other row is dropped."""
        ids = sorted({self._wid[s.session_id] for s in group if s.session_id in self._wid})
        wid = ids[0] if ids else merged.session_id
        for old in ids[1:]:
            db.delete_window(self.conn, old)
            self._acted.setdefault(wid, set()).update(self._acted.pop(old, set()))
            self._tl.pop(("w", old), None)
        for s in group:
            self._wid[s.session_id] = wid
        self.conn.executemany("UPDATE sessions SET window_id = ? WHERE session_id = ?",
                              [(wid, s.session_id) for s in group])
        self.conn.commit()
        return wid

    def _windows(self, ip, now, changed):
        """Re-assess the windows of one source IP that hold a changed session and can still be acted on; block
        when _may_block allows it, review each window once."""
        acted = []
        mine = [s for s, v in self._sessions.values() if v and s.src_ip == ip and s.commands]
        for group in ip_windows(mine, self.gap_s):
            if not changed & {s.session_id for s in group}:
                continue
            merged = merge_window(group)
            wid = self._window_id(group, merged)
            if now - _last_activity(merged) > self.act_window_s:
                continue
            hits, beliefs, timing, csets, decision = self._assess(merged, key=("w", wid))
            db.store_window(self.conn, wid, ip, merged.started_epoch, _last_activity(merged), len(group),
                            evidence_commands(merged), beliefs, csets, timing, decision, now)
            newest = max(group, key=lambda s: (s.started_epoch, s.session_id))
            if self._act(wid, ip, newest.session_id, decision, now, merged):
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
        hits, beliefs, timing, csets, decision = self._assess(s, v, key=("s", meta))
        db.store_session(self.conn, s, beliefs, csets, hits, decision, now, verified=v, p_timing=timing,
                         window_id=self._wid.get(s.session_id))
        self._sessions[meta] = (s, v)

    def _error(self, meta, e):
        """Remember an unstorable recording; only the newest MAX_ERRORS are kept (bug 57)."""
        self.conn.rollback()
        self.errors.append((meta, f"{type(e).__name__}: {e}"))
        del self.errors[:-MAX_ERRORS]

    def _verified(self, meta, s):
        return self.owner_ok(meta, s.user) and verified(self.conn, s)

    def _evict(self, now):
        """Forget recordings too old to join a window that can still be acted on (final review I3); their files
        are read again only if they change."""
        horizon = now - self.gap_s - self.act_window_s
        for meta, (s, _) in list(self._sessions.items()):
            if _last_activity(s) < horizon:
                del self._sessions[meta]
                self._tl.pop(("s", meta), None)
                wid = self._wid.pop(s.session_id, None)
                if wid and wid not in self._wid.values():
                    self._tl.pop(("w", wid), None)

    def poll(self):
        now = self.clock()
        ips, changed = set(), set()
        for meta in self._changed():
            s = load_recording(meta)
            # record-shell names every file after its session id: anything else is not one of its recordings,
            # and a second file must not take over another recording's rows (final review I2)
            if s is None or not s.session_id or os.path.basename(meta)[: -len(".meta.json")] != s.session_id:
                continue
            try:
                v = self._verified(meta, s)
                self._store(meta, s, v, now)
            except (ValueError, TypeError, OverflowError, sqlite3.Error) as e:
                # the files are attacker-writable: one bad recording (a src_port too big for SQLite, ...) is
                # skipped, it must not abort the poll and hide every recording after it (audit 2026-12-09)
                self._error(meta, e)
                continue
            if v:
                ips.add(s.src_ip)
                changed.add(s.session_id)
        # a login can be logged (or back-filled) after its recording was first read: look again
        for meta, (s, v) in list(self._sessions.items()):
            try:
                if v or not self._verified(meta, s):
                    continue
                self._store(meta, s, True, now)
            except (ValueError, TypeError, OverflowError, sqlite3.Error) as e:   # same guard as above (bug 58)
                self._error(meta, e)
                continue
            ips.add(s.src_ip)
            changed.add(s.session_id)
        acted = []
        for ip in sorted(ips):
            acted += self._windows(ip, now, changed)
        self._evict(now)
        self._run_checks(now)
        return acted
