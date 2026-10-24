"""
features.py — turn a group of Events from ONE source IP into a fixed numeric feature vector.

Pure standard library: no numpy, no sklearn. This runs anywhere, including live on the
victim (Python 3.14). Training and scoring use these same vectors, so the model always
sees exactly what the live pipeline produces.

Feature choice follows the SSH-detection literature (per-IP windowed behaviour): how many
attempts, how fast, how many failed, how many distinct usernames, and the timing between
attempts. A human mistyping a password looks very different from Hydra on these axes.
"""

from events import SSH_AUTH_FAIL, SSH_INVALID_USER, SSH_LOGIN_OK, HTTP_REQUEST

# Order matters: the model is trained on this exact order. Append new features at the end only.
FEATURE_NAMES = (
    "events",            # total events from this IP in the window
    "ssh_fail",          # failed SSH logins
    "ssh_invalid",       # attempts on non-existent users
    "ssh_ok",            # successful logins
    "http_total",        # HTTP requests
    "http_404",          # HTTP 404s
    "failure_ratio",     # ssh_fail / (ssh_fail + ssh_ok), 0 if no SSH auth
    "notfound_ratio",    # http_404 / http_total, 0 if no HTTP
    "unique_users",      # distinct usernames seen
    "duration",          # seconds between first and last event
    "rate",              # events per second over the window
    "mean_gap",          # mean seconds between consecutive events
    "min_gap",           # smallest gap (automation is fast and regular)
    "std_gap",           # variation in the gaps (scripts are steadier than people)
)

# Plain-language names, used when the ML explains which features made an IP look abnormal.
FEATURE_LABELS = {
    "events": "events", "ssh_fail": "failed SSH logins", "ssh_invalid": "non-existent usernames tried",
    "ssh_ok": "successful logins", "http_total": "HTTP requests", "http_404": "HTTP 404s",
    "failure_ratio": "share of logins that failed", "notfound_ratio": "share of requests that were 404",
    "unique_users": "distinct usernames", "duration": "activity span (s)", "rate": "events per second",
    "mean_gap": "average gap between events (s)", "min_gap": "shortest gap (s)",
    "std_gap": "variation in gaps (s)",
}


def _gaps(times):
    ordered = sorted(times)
    return [b - a for a, b in zip(ordered, ordered[1:])]


def _std(xs, mean):
    if len(xs) < 2:
        return 0.0
    return (sum((x - mean) ** 2 for x in xs) / len(xs)) ** 0.5


def extract(events):
    """events: a non-empty list of Events, all from the same IP. Returns a list[float]."""
    n = len(events)
    ssh_fail = sum(e.event_type == SSH_AUTH_FAIL for e in events)
    ssh_invalid = sum(e.event_type == SSH_INVALID_USER for e in events)
    ssh_ok = sum(e.event_type == SSH_LOGIN_OK for e in events)
    http = [e for e in events if e.event_type == HTTP_REQUEST]
    http_404 = sum(e.status == 404 for e in http)
    users = {e.user for e in events if e.user}

    ssh_auth = ssh_fail + ssh_ok
    failure_ratio = ssh_fail / ssh_auth if ssh_auth else 0.0
    notfound_ratio = http_404 / len(http) if http else 0.0

    times = [e.ts.timestamp() for e in events]
    duration = max(times) - min(times)
    rate = n / duration if duration > 0 else float(n)   # all-at-once bursts score high
    gaps = _gaps(times)
    mean_gap = sum(gaps) / len(gaps) if gaps else 0.0
    min_gap = min(gaps) if gaps else 0.0
    std_gap = _std(gaps, mean_gap)

    values = {
        "events": n, "ssh_fail": ssh_fail, "ssh_invalid": ssh_invalid, "ssh_ok": ssh_ok,
        "http_total": len(http), "http_404": http_404, "failure_ratio": failure_ratio,
        "notfound_ratio": notfound_ratio, "unique_users": len(users), "duration": duration,
        "rate": rate, "mean_gap": mean_gap, "min_gap": min_gap, "std_gap": std_gap,
    }
    return [float(values[name]) for name in FEATURE_NAMES]


SSH_AUTH_TYPES = (SSH_AUTH_FAIL, SSH_INVALID_USER, SSH_LOGIN_OK)


def ssh_view(events):
    """Only the SSH authentication events: what the live ML's long window looks at."""
    return [e for e in events if e.event_type in SSH_AUTH_TYPES]


def training_vectors(groups, min_ssh=4):
    """Feature vectors for training: each group as a whole AND its SSH-only view (when it has
    enough SSH events), so the model learns normal behaviour at both horizons the live detector
    scores. Training on only one view made long, normal admin sessions look anomalous."""
    out = []
    for g in groups:
        out.append(extract(g))
        v = ssh_view(g)
        if len(v) >= min_ssh and len(v) < len(g):
            out.append(extract(v))
    return out


def group_by_ip(events, window_seconds=60):
    """Split an event stream into (ip, [events]) groups: consecutive events from one IP
    whose span stays within window_seconds. A new group starts when the window is exceeded.
    Returns a list of (ip, events) in first-seen order."""
    buckets = {}
    groups = []
    for e in sorted(events, key=lambda e: e.ts):
        if not e.src_ip:
            continue
        ts = e.ts.timestamp()
        cur = buckets.get(e.src_ip)
        if cur is None or ts - cur["start"] > window_seconds:
            cur = {"start": ts, "events": []}
            buckets[e.src_ip] = cur
            groups.append((e.src_ip, cur["events"]))
        cur["events"].append(e)
    return [(ip, evs) for ip, evs in groups if evs]
