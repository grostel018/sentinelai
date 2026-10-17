"""
ml_detector.py — the ML running as a live detector, not just a score on rule incidents.

The rules fire on bursts. A slow attack never trips them, so to make the AI visibly catch
what the rules miss, the model scores each source IP's recent behaviour on every event and
raises an advisory `ml_anomaly` alert when the score crosses the trained threshold.

Advisory by design (ADR-002): an `ml_anomaly` is shown and explained but is NOT in the
responder's block list, so the ML never blocks on its own. If no model is loaded (e.g. no
sklearn), this does nothing and the pipeline runs rules-only.
"""

from datetime import timedelta

from detector import Incident
from features import extract

ML_ANOMALY = "ml_anomaly"

DEFAULTS = {
    "window_seconds": 120,   # how much of an IP's recent history to score
    "min_events": 3,         # don't score one or two stray events
    "cooldown_seconds": 120, # one alert per IP per window
}


class MLDetector:
    def __init__(self, model, config=None):
        self.model = model
        self.cfg = {**DEFAULTS, **(config or {})}
        self._buf = {}          # ip -> [events within window]
        self._last_fired = {}   # ip -> ts of last ml_anomaly

    def _relevant(self, e):
        return e.src_ip and e.event_type in ("ssh_auth_fail", "ssh_invalid_user",
                                              "ssh_login_ok", "http_request")

    def feed(self, event):
        """Update the IP's window and score it. Returns (incidents, score_or_None) for this IP."""
        if self.model is None or not self._relevant(event):
            return [], None
        buf = self._buf.setdefault(event.src_ip, [])
        buf.append(event)
        cutoff = event.ts - timedelta(seconds=self.cfg["window_seconds"])
        while buf and buf[0].ts < cutoff:
            buf.pop(0)
        if len(buf) < self.cfg["min_events"]:
            return [], None

        risk, is_anomaly = self.model.score(buf)
        incidents = []
        if is_anomaly and self._cooldown_ok(event.src_ip, event.ts):
            self._last_fired[event.src_ip] = event.ts
            incidents.append(Incident(
                kind=ML_ANOMALY, src_ip=event.src_ip, first_ts=buf[0].ts, last_ts=event.ts,
                count=len(buf), severity="medium", attack_ids=(),
                summary=f"ML flagged {event.src_ip} as anomalous (risk {risk:.2f}) from "
                        f"{len(buf)} events — no rule threshold was crossed",
                evidence=tuple(e.raw for e in buf[-10:] if e.raw)))
        return incidents, float(risk)

    def _cooldown_ok(self, ip, ts):
        last = self._last_fired.get(ip)
        return last is None or ts - last >= timedelta(seconds=self.cfg["cooldown_seconds"])

    def current_score(self, ip):
        """Latest risk for an IP from its buffered events, or None."""
        buf = self._buf.get(ip)
        if self.model is None or not buf or len(buf) < self.cfg["min_events"]:
            return None
        return float(self.model.score(buf)[0])
