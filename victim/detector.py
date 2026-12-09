"""
detector.py — rule-based detection over a stream of Events.

Pure logic: no files, no database, no firewall. Feed it events, get Incidents back.
Windows are measured in EVENT time (the log's own timestamps), not wall-clock time,
so replaying a saved log gives exactly the same result as watching it live.

Rules (thresholds in config.toml):
  ssh_bruteforce       N ssh_auth_fail from one IP inside a window         T1110.001
  ssh_user_enum        N ssh_invalid_user from one IP inside a window      T1110
  web_recon            N HTTP 404s from one IP inside a window             T1595.003
  recon_and_bruteforce recon and brute force from the same IP, either order, within a window

Only ssh_auth_fail counts toward brute force. A non-existent user also logs
ssh_invalid_user, which would double-count (see docs/adr/ADR-001-event-schema.md).
"""

import bisect
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional, Tuple

from events import SSH_AUTH_FAIL, SSH_INVALID_USER, HTTP_REQUEST

DEFAULTS = {
    "ssh_burst_failures": 3, "ssh_burst_seconds": 5,
    "ssh_sustained_failures": 5, "ssh_sustained_seconds": 60,
    "ssh_enum_invalid_users": 3, "ssh_enum_seconds": 60,
    "web_recon_404s": 5, "web_recon_seconds": 10,
    "correlation_seconds": 900,
    "cooldown_seconds": 60,
}

BRUTEFORCE = "ssh_bruteforce"
USER_ENUM = "ssh_user_enum"
WEB_RECON = "web_recon"
CORRELATED = "recon_and_bruteforce"

SEVERITY = {BRUTEFORCE: "high", USER_ENUM: "medium", WEB_RECON: "low", CORRELATED: "critical"}
ATTACK_IDS = {
    BRUTEFORCE: ("T1110.001",),
    USER_ENUM: ("T1110",),
    WEB_RECON: ("T1595.003",),
    CORRELATED: ("T1595.003", "T1110.001"),
}

_KEEP_SECONDS = 3600   # history kept per (IP, signal); older entries are dropped
_MAX_EVIDENCE = 10
_PURGE_EVERY = 1000    # events between sweeps of addresses that went quiet (memory stays bounded on a long run)


@dataclass(frozen=True)
class Incident:
    kind: str
    src_ip: str
    first_ts: datetime
    last_ts: datetime
    count: int
    severity: str
    attack_ids: Tuple[str, ...]
    summary: str
    evidence: Tuple[str, ...]
    risk: Optional[float] = None      # ML anomaly risk 0..1, set on ml_anomaly incidents
    attack_prob: Optional[float] = None   # classifier P(attack) for that IP, if a classifier is loaded
    factors: Tuple[dict, ...] = ()    # ML explanation: features furthest from normal (ml.Model.explain)


class Detector:
    def __init__(self, config=None):
        self.cfg = {**DEFAULTS, **(config or {})}
        self._seen = defaultdict(list)   # (ip, signal) -> sorted [(ts, raw)]
        self._last_fired = {}            # (ip, kind) -> ts of last incident
        self._fired_first = {}           # (ip, kind) -> first event ts of that incident (correlation start)
        self._fed, self._newest = 0, None

    def _purge(self):
        """Forget addresses with no signal inside the history horizon (audit 2026-12-09: every address ever seen
        used to stay in memory for the life of the process; a public victim sees thousands a day)."""
        horizon = self._newest - timedelta(seconds=max(_KEEP_SECONDS, self.cfg["correlation_seconds"],
                                                       self.cfg["cooldown_seconds"]))
        for key in [k for k, v in self._seen.items() if not v or v[-1][0] < horizon]:
            del self._seen[key]
        for key in [k for k, ts in self._last_fired.items() if ts < horizon]:
            del self._last_fired[key]
            self._fired_first.pop(key, None)

    def feed(self, event):
        """Process one Event; return a list of new Incidents (usually empty)."""
        if not event.src_ip:
            return []
        self._newest = event.ts if self._newest is None else max(self._newest, event.ts)
        self._fed += 1
        if self._fed % _PURGE_EVERY == 0:
            self._purge()
        signal = self._signal(event)
        if signal is None:
            return []

        entries = self._seen[(event.src_ip, signal)]
        bisect.insort(entries, (event.ts, event.raw))   # events can arrive slightly out of order
        latest = entries[-1][0]
        cutoff = latest - timedelta(seconds=_KEEP_SECONDS)
        while entries and entries[0][0] < cutoff:
            entries.pop(0)

        hit = self._check(signal, entries, latest)
        if hit is None:
            return []
        kind, window_entries, secs = hit
        if not self._cooldown_ok(event.src_ip, kind, latest):
            return []

        incidents = [self._incident(kind, event.src_ip, window_entries, secs)]
        self._last_fired[(event.src_ip, kind)] = latest
        self._fired_first[(event.src_ip, kind)] = window_entries[0][0]
        incidents += self._correlate(event.src_ip, kind, latest, window_entries)
        return incidents

    @staticmethod
    def _signal(event):
        if event.event_type == SSH_AUTH_FAIL:
            return "ssh_fail"
        if event.event_type == SSH_INVALID_USER:
            return "ssh_invalid"
        if event.event_type == HTTP_REQUEST and event.status == 404:
            return "http_404"
        return None

    def _window(self, entries, latest, secs):
        start = latest - timedelta(seconds=secs)
        return [x for x in entries if x[0] > start]

    def _check(self, signal, entries, latest):
        c = self.cfg
        if signal == "ssh_fail":
            for need, secs in ((c["ssh_burst_failures"], c["ssh_burst_seconds"]),
                               (c["ssh_sustained_failures"], c["ssh_sustained_seconds"])):
                w = self._window(entries, latest, secs)
                if len(w) >= need:
                    return BRUTEFORCE, w, secs
        elif signal == "ssh_invalid":
            w = self._window(entries, latest, c["ssh_enum_seconds"])
            if len(w) >= c["ssh_enum_invalid_users"]:
                return USER_ENUM, w, c["ssh_enum_seconds"]
        elif signal == "http_404":
            w = self._window(entries, latest, c["web_recon_seconds"])
            if len(w) >= c["web_recon_404s"]:
                return WEB_RECON, w, c["web_recon_seconds"]
        return None

    def _cooldown_ok(self, ip, kind, latest):
        last = self._last_fired.get((ip, kind))
        return last is None or latest - last >= timedelta(seconds=self.cfg["cooldown_seconds"])

    def _correlate(self, ip, kind, latest, window_entries):
        other = {BRUTEFORCE: WEB_RECON, WEB_RECON: BRUTEFORCE}.get(kind)
        if other is None:
            return []
        prior = self._last_fired.get((ip, other))
        if prior is None or abs(latest - prior) > timedelta(seconds=self.cfg["correlation_seconds"]):
            return []
        if not self._cooldown_ok(ip, CORRELATED, latest):
            return []
        self._last_fired[(ip, CORRELATED)] = latest
        # the earlier stage started at its own first event, not when its incident fired (audit 2026-12-09)
        first = min(self._fired_first.get((ip, other), prior), window_entries[0][0])
        return [Incident(
            kind=CORRELATED, src_ip=ip, first_ts=first, last_ts=max(prior, latest),
            count=len(window_entries), severity=SEVERITY[CORRELATED], attack_ids=ATTACK_IDS[CORRELATED],
            summary=f"{ip} scanned the web server and attacked SSH within "
                    f"{int(abs(latest - prior).total_seconds())}s",
            evidence=tuple(r for _, r in window_entries[-_MAX_EVIDENCE:]),
        )]

    def _incident(self, kind, ip, entries, secs):
        what = {BRUTEFORCE: "failed SSH logins", USER_ENUM: "attempts on non-existent SSH users",
                WEB_RECON: "HTTP 404 responses"}[kind]
        return Incident(
            kind=kind, src_ip=ip, first_ts=entries[0][0], last_ts=entries[-1][0], count=len(entries),
            severity=SEVERITY[kind], attack_ids=ATTACK_IDS[kind],
            summary=f"{len(entries)} {what} from {ip} within {secs}s",
            evidence=tuple(r for _, r in entries[-_MAX_EVIDENCE:]),
        )
