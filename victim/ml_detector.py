"""
ml_detector.py — the ML running as a live detector, not just a score on rule incidents.

The rules fire on bursts. A slow attack never trips them, so to make the AI visibly catch
what the rules miss, the model scores each source IP's recent behaviour on every event and
raises an `ml_anomaly` alert when the score crosses the trained threshold.

Two windows per IP:
  * short (window_seconds, all relevant events): reacts quickly to stealthy-but-steady attacks.
  * long  (long_window_seconds, SSH authentication events only): catches very slow guessing
    (minutes between attempts) that never fills the short window. Web browsing is left out of
    the long window so a normal user's long session does not pile up into an "anomaly".

Each alert carries the anomaly risk, the classifier's P(attack) for the same window, and the
features that made the IP look abnormal (ml.Model.explain), so the responder can decide and the
dashboard/LLM can say *why*. What happens next is the responder's call (ADR-003): P(attack) at
or above the block threshold -> short self-expiring block, otherwise human review.

Escalation: an IP first alerted as "review" is re-alerted immediately (ignoring the cooldown)
once its P(attack) reaches the block threshold, so a slow attacker cannot sit in review forever.
If no model is loaded (e.g. no sklearn), this does nothing and the pipeline runs rules-only.
"""

from datetime import timedelta

from detector import Incident
from events import SSH_AUTH_FAIL, SSH_INVALID_USER, SSH_LOGIN_OK

ML_ANOMALY = "ml_anomaly"
_SSH_AUTH = (SSH_AUTH_FAIL, SSH_INVALID_USER, SSH_LOGIN_OK)

DEFAULTS = {
    "window_seconds": 120,       # how much of an IP's recent history to score
    "min_events": 3,             # don't score one or two stray events
    "long_window_seconds": 900,  # slow-attack horizon (SSH auth events only); 0 disables
    "long_min_events": 4,
    "cooldown_seconds": 120,     # one alert per IP per window
    "escalate_prob": None,       # None -> the model's calibrated block threshold
}


def _trim(buf, now, secs):
    cutoff = now - timedelta(seconds=secs)
    while buf and buf[0].ts < cutoff:
        buf.pop(0)


class MLDetector:
    def __init__(self, model, config=None):
        self.model = model
        self.cfg = {**DEFAULTS, **(config or {})}
        self._buf = {}          # ip -> [events within the short window]
        self._long = {}         # ip -> [SSH auth events within the long window]
        self._last_fired = {}   # ip -> ts of last ml_anomaly
        self._last_prob = {}    # ip -> P(attack) of the last ml_anomaly
        self._fed = 0
        esc = self.cfg["escalate_prob"]
        self.escalate_prob = esc if esc is not None else getattr(model, "block_prob", None)

    def _relevant(self, e):
        return e.src_ip and e.event_type in ("ssh_auth_fail", "ssh_invalid_user",
                                              "ssh_login_ok", "http_request")

    def feed(self, event):
        """Update the IP's windows and score them. Returns (incidents, score_or_None) for this IP."""
        if self.model is None or not self._relevant(event):
            return [], None
        ip = event.src_ip
        self._fed += 1
        if self._fed % 1000 == 0:
            self._purge(event.ts)
        buf = self._buf.setdefault(ip, [])
        buf.append(event)
        _trim(buf, event.ts, self.cfg["window_seconds"])

        scored = []   # (risk, is_anomaly, events, horizon_seconds)
        if len(buf) >= self.cfg["min_events"]:
            scored.append((*self.model.score(buf), buf, self.cfg["window_seconds"]))
        if self.cfg["long_window_seconds"] and event.event_type in _SSH_AUTH:
            long = self._long.setdefault(ip, [])
            long.append(event)
            _trim(long, event.ts, self.cfg["long_window_seconds"])
            # Only worth a second look when it holds more than the short window already scored.
            if len(long) >= self.cfg["long_min_events"] and long[0].ts < buf[0].ts:
                scored.append((*self.model.score(long), long, self.cfg["long_window_seconds"]))
        if not scored:
            return [], None

        risk, is_anomaly, events, horizon = max(scored, key=lambda s: s[0])
        incidents = []
        if not is_anomaly:
            return incidents, float(risk)
        prob = self._attack_prob(events)
        if self._cooldown_ok(ip, event.ts) or self._escalates(ip, prob):
            self._last_fired[ip] = event.ts
            self._last_prob[ip] = prob
            factors = tuple(self.model.explain(events)) if hasattr(self.model, "explain") else ()
            why = "; ".join(f"{f['label']} {f['value']:g} (normal ≈{f['typical']:g})" for f in factors)
            incidents.append(Incident(
                kind=ML_ANOMALY, src_ip=ip, first_ts=events[0].ts, last_ts=event.ts,
                count=len(events), severity="medium", attack_ids=(),
                summary=f"ML flagged {ip} as anomalous (risk {risk:.2f}"
                        + (f", P(attack) {prob:.2f}" if prob is not None else "") + f") from {len(events)} events "
                        f"over {horizon}s — no rule threshold was crossed" + (f". Unusual: {why}" if why else ""),
                evidence=tuple(e.raw for e in events[-10:] if e.raw),
                risk=float(risk), attack_prob=prob, factors=factors))
        return incidents, float(risk)

    def _purge(self, now):
        """Forget addresses idle for longer than every window and the cooldown (audit 2026-12-09: per-IP state
        used to grow for the life of the process)."""
        horizon = now - timedelta(seconds=max(self.cfg["window_seconds"], self.cfg["long_window_seconds"] or 0,
                                              self.cfg["cooldown_seconds"]))
        for ip in list(self._buf):
            buf, long = self._buf[ip], self._long.get(ip, [])
            last = max([e.ts for e in buf[-1:] + long[-1:]], default=None)
            if last is None or last < horizon:
                self._buf.pop(ip, None)
                self._long.pop(ip, None)
                fired = self._last_fired.get(ip)
                if fired is None or fired < horizon:
                    self._last_fired.pop(ip, None)
                    self._last_prob.pop(ip, None)

    def _attack_prob(self, events):
        fn = getattr(self.model, "attack_probability", None)
        return fn(events) if fn else None

    def _escalates(self, ip, prob):
        last = self._last_prob.get(ip)
        return (self.escalate_prob is not None and prob is not None and last is not None
                and last < self.escalate_prob <= prob)

    def _cooldown_ok(self, ip, ts):
        last = self._last_fired.get(ip)
        return last is None or ts - last >= timedelta(seconds=self.cfg["cooldown_seconds"])

    def current_score(self, ip):
        """Latest risk for an IP from its buffered events, or None."""
        buf = self._buf.get(ip)
        if self.model is None or not buf or len(buf) < self.cfg["min_events"]:
            return None
        return float(self.model.score(buf)[0])
