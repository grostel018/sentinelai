"""
synth.py — generate synthetic Event streams for training and evaluation.

Real captured logs are limited (one Hydra run, one GoBuster run). To train and test the
ML scorer we also need controlled variety: fast and slow brute force, enumeration, web
scanning, and realistic benign traffic. Every generator is seeded, so datasets are
reproducible and the report can state exactly how they were made.

These are LABELLED groups: each generator returns a list of Events from one source IP,
tagged benign or attack by the caller (see mldata.py).
"""

import random
from datetime import datetime, timedelta, timezone

from events import (Event, SSH, NGINX, SSH_AUTH_FAIL, SSH_INVALID_USER, SSH_LOGIN_OK, HTTP_REQUEST)

TZ = timezone(timedelta(hours=3))
BASE = datetime(2026, 10, 1, 12, 0, 0, tzinfo=TZ)
COMMON_USERS = ["admin", "root", "test", "user", "oracle", "postgres", "ubuntu", "git", "ftp"]


def _ssh(ts, etype, ip, user):
    return Event(ts=ts, source=SSH, event_type=etype, src_ip=ip, user=user, host="victim", raw="synth")


def _http(ts, ip, status, path="/x"):
    return Event(ts=ts, source=NGINX, event_type=HTTP_REQUEST, src_ip=ip, method="GET",
                 path=path, status=status, raw="synth")


def ssh_bruteforce(rng, ip, start=BASE, n=None, gap=None, jitter=0.1):
    """Fast automated password guessing: many failures, one user, short regular gaps."""
    n = n or rng.randint(8, 40)
    gap = gap if gap is not None else rng.uniform(0.2, 1.5)
    user = rng.choice(COMMON_USERS)
    t = start
    out = []
    for _ in range(n):
        out.append(_ssh(t, SSH_AUTH_FAIL, ip, user))
        t += timedelta(seconds=max(0.05, gap + rng.uniform(-jitter, jitter)))
    return out


def ssh_slow_bruteforce(rng, ip, start=BASE, n=None):
    """Stealthier guessing: fewer attempts, longer gaps (the known hard case)."""
    n = n or rng.randint(5, 10)
    user = rng.choice(COMMON_USERS)
    t = start
    out = []
    for _ in range(n):
        out.append(_ssh(t, SSH_AUTH_FAIL, ip, user))
        t += timedelta(seconds=rng.uniform(6, 13))
    return out


def ssh_stealth_bruteforce(rng, ip, start=BASE, n=None, gap=None):
    """Low-and-slow guessing designed to stay UNDER the rule thresholds: gaps long enough
    that no burst window (3 in 5s) or sustained window (5 in 60s) ever fills. This is the
    case rules are expected to miss and the ML scorer is expected to catch."""
    n = n or rng.randint(4, 9)
    gap = gap if gap is not None else rng.uniform(20, 45)   # > 60s/5 and far above burst
    user = rng.choice(COMMON_USERS)
    t = start
    out = []
    for _ in range(n):
        out.append(_ssh(t, SSH_AUTH_FAIL, ip, user))
        t += timedelta(seconds=gap + rng.uniform(-3, 3))
    return out


def ssh_user_enum(rng, ip, start=BASE, n=None):
    """Trying many different non-existent usernames."""
    n = n or rng.randint(5, 25)
    t = start
    out = []
    for i in range(n):
        out.append(_ssh(t, SSH_INVALID_USER, ip, f"{rng.choice(COMMON_USERS)}{rng.randint(1, 99)}"))
        t += timedelta(seconds=rng.uniform(0.3, 2.0))
    return out


def web_recon(rng, ip, start=BASE, n=None):
    """Directory scanning: many 404s in a burst."""
    n = n or rng.randint(10, 60)
    t = start
    out = []
    for _ in range(n):
        status = 404 if rng.random() < 0.9 else 200
        out.append(_http(t, ip, status, f"/{rng.randint(0, 99999):05d}"))
        t += timedelta(seconds=rng.uniform(0.05, 0.4))
    return out


def benign_login(rng, ip, start=BASE):
    """A real user: one or two successful logins, maybe a single typo, spread out."""
    t = start
    out = []
    if rng.random() < 0.3:
        out.append(_ssh(t, SSH_AUTH_FAIL, ip, "kali"))      # one mistyped password
        t += timedelta(seconds=rng.uniform(2, 8))
    for _ in range(rng.randint(1, 3)):
        out.append(_ssh(t, SSH_LOGIN_OK, ip, "kali"))
        t += timedelta(seconds=rng.uniform(5, 40))
    return out


def benign_web(rng, ip, start=BASE):
    """A browser or health check: mostly 200s, the odd 404, slow."""
    t = start
    out = []
    for _ in range(rng.randint(2, 8)):
        status = 200 if rng.random() < 0.85 else 404
        out.append(_http(t, ip, status, rng.choice(["/", "/index.html", "/about", "/favicon.ico"])))
        t += timedelta(seconds=rng.uniform(1, 20))
    return out


def ssh_very_slow_bruteforce(rng, ip, start=BASE, n=None):
    """Extremely slow guessing: 1-3 min between attempts. Defeats every time-window rule."""
    n = n or rng.randint(4, 7)
    user = rng.choice(COMMON_USERS)
    t = start
    out = []
    for _ in range(n):
        out.append(_ssh(t, SSH_AUTH_FAIL, ip, user))
        t += timedelta(seconds=rng.uniform(60, 180))
    return out


def credential_stuffing(rng, ip, start=BASE, n=None):
    """Password spray: failed logins spread across many DIFFERENT valid-looking users."""
    n = n or rng.randint(6, 20)
    t = start
    out = []
    for _ in range(n):
        out.append(_ssh(t, SSH_AUTH_FAIL, ip, rng.choice(COMMON_USERS)))
        t += timedelta(seconds=rng.uniform(1, 6))
    return out


def benign_burst(rng, ip, start=BASE):
    """Legitimate automation/CI: several quick SUCCESSFUL logins (stresses false positives)."""
    t = start
    out = []
    for _ in range(rng.randint(4, 10)):
        out.append(_ssh(t, SSH_LOGIN_OK, ip, rng.choice(["ci", "deploy", "backup"])))
        t += timedelta(seconds=rng.uniform(0.5, 3))
    return out


def benign_admin_session(rng, ip, start=BASE):
    """A legitimate admin over 10-25 minutes: repeated logins (the odd typo) and some browsing.
    Long-horizon normal traffic, so the ML's long window learns that slow != malicious."""
    t = start
    out = []
    for _ in range(rng.randint(3, 6)):
        out += benign_login(rng, ip, start=t)
        t = out[-1].ts + timedelta(seconds=rng.uniform(60, 300))
        if rng.random() < 0.6:
            out += benign_web(rng, ip, start=t)
            t = out[-1].ts + timedelta(seconds=rng.uniform(30, 200))
    return out


def benign_typo_streak(rng, ip, start=BASE):
    """A real person fumbling a password: maybe a wrong username first, then 2-4 failed
    passwords a few seconds apart, then success. Added after the real capture benign-02.log
    (a user who mistyped four times) was blocked by the first AI version: the synthetic users
    above only ever made one typo, so the model had never seen this normal pattern."""
    t = start
    out = []
    if rng.random() < 0.4:
        out.append(_ssh(t, SSH_INVALID_USER, ip, "test-user"))
        t += timedelta(seconds=rng.uniform(3, 10))
    if rng.random() < 0.5:   # already logged in once earlier in the session
        out.append(_ssh(t, SSH_LOGIN_OK, ip, "kali"))
        t += timedelta(seconds=rng.uniform(20, 60))
    for _ in range(rng.randint(2, 4)):
        out.append(_ssh(t, SSH_AUTH_FAIL, ip, "kali"))
        t += timedelta(seconds=rng.uniform(5, 15))
    out.append(_ssh(t, SSH_LOGIN_OK, ip, "kali"))
    return out


# Default sets — used by training and existing tests.
ATTACK = {"ssh_bruteforce": ssh_bruteforce, "ssh_slow_bruteforce": ssh_slow_bruteforce,
          "ssh_user_enum": ssh_user_enum, "web_recon": web_recon}
BENIGN = {"benign_login": benign_login, "benign_web": benign_web, "benign_admin_session": benign_admin_session,
          "benign_typo_streak": benign_typo_streak}
STEALTH = {"ssh_stealth_bruteforce": ssh_stealth_bruteforce}

# Richer sets — used only by the full evaluation (evaluation_dataset).
EVAL_ATTACKS = {**ATTACK, "ssh_stealth_bruteforce": ssh_stealth_bruteforce,
                "ssh_very_slow_bruteforce": ssh_very_slow_bruteforce,
                "credential_stuffing": credential_stuffing}
EVAL_BENIGN = {**BENIGN, "benign_burst": benign_burst}


# Normal traffic the DECIDER must learn but the DETECTOR should not: repeated failed logins are
# exactly what slow brute force looks like, so teaching the anomaly detector they are "normal"
# blinds it to slow guessing. The detector over-flags them; the classifier sorts them out.
DECIDER_ONLY_BENIGN = ("benign_typo_streak",)


def evaluation_dataset(seed, attack_each=40, benign_each=90, skip=()):
    """Richer labelled set that also records each group's attack type (for per-type metrics).
    Returns (groups, labels, types): types[i] is the generator name or 'benign'.
    `skip` leaves out generators by name (the same seed still gives the same other groups
    only when skip is unchanged)."""
    rng = random.Random(seed)
    groups, labels, types = [], [], []

    def add(gen, name, count, label):
        for i in range(count):
            ip = f"{10 + label}.{hash(name) % 200}.{i // 256}.{i % 256}"
            g = gen(rng, ip, start=BASE + timedelta(minutes=rng.randint(0, 100000)))
            if g:
                groups.append(g)
                labels.append(label)
                types.append(name if label else "benign")

    for name, gen in EVAL_ATTACKS.items():
        if name not in skip:
            add(gen, name, attack_each, 1)
    for name, gen in EVAL_BENIGN.items():
        if name not in skip:
            add(gen, name, benign_each, 0)
    return groups, labels, types


def _build(rng, attack_spec, attack_each, benign_each):
    groups, labels = [], []

    def add(gen, count, label):
        for i in range(count):
            ip = f"10.{label}.{i // 256}.{i % 256}"
            start = BASE + timedelta(minutes=rng.randint(0, 100000))
            g = gen(rng, ip, start=start)
            if g:
                groups.append(g)
                labels.append(label)

    for gen in attack_spec.values():
        add(gen, attack_each, 1)
    for gen in BENIGN.values():
        add(gen, benign_each, 0)
    return groups, labels


def labelled_dataset(seed=1, attack_each=60, benign_each=120):
    """Mixed dataset (all attack types + benign). 1 = attack, 0 = benign. Reproducible by seed."""
    return _build(random.Random(seed), ATTACK, attack_each, benign_each)


def stealth_dataset(seed=3, attack_each=120, benign_each=120):
    """Stealth-only dataset: low-and-slow brute force vs benign. This is where rules are
    expected to fail and the ML scorer is expected to earn its place."""
    return _build(random.Random(seed), STEALTH, attack_each, benign_each)
