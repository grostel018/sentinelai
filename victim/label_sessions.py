"""
label_sessions.py — give recorded sessions their ground-truth class from the login account.

Each lab account is one class source (Block 3, docs/dev/superpowers/plans/2026-12-02-block-3-three-classes.md):
    intruder -> human (typed intruder sessions, any IP)     deploy   -> human (the owner, typed)
    testuser -> script (bots)                               agentlab -> ai_agent
Sessions that start on or after ACCOUNT_LABELS_FROM get the label of their account (label_source "account");
exec sessions of the human accounts get none (automation from a person's account is not a person typing).
Account rows are re-derived whenever their recording is passed in again (it may have grown since).
Older sessions were labelled by matching start times to the attack ledger; those rows were migrated once
(--migrate-v1) and are now frozen: kept as they are in labels.csv, never relabelled. Older sessions not in
labels.csv stay unlabelled (they may be connection tests). Ids in excluded.csv are never labelled, and a row
written before its id was excluded is removed with its fixture.

The ledger is still read, but only to group the sessions of one run (run_id, used for grouped CV splits).
Ledger times come from the attacker's clock, so each ledger is aligned batch by batch (--clock-skew).

    python3 label_sessions.py --rec-dir /var/log/skynet-sessions --fixtures "logs/sessions/*.json" \
        --ledger ledger.jsonl --out logs/sessions
    python3 label_sessions.py --out logs/sessions --migrate-v1      # once: v1 labels.csv -> v2
"""

import argparse
import collections
import csv
import dataclasses
import glob
import json
import math
import os
import re
import statistics
import sys

from sessions import CLASSES, load_dir, load_fixture, save_fixture

WINDOW_S = 5.0                # tolerance when ledger times are used as they are
SKEW_SEARCH_S = 1.5           # with a measured clock skew, search this far either side of it
ALIGNED_WINDOW_S = 1.0       # tolerance after the ledger is aligned to the victim clock (estimate_offset)
CSV_NAME = "labels.csv"
CSV_FIELDS = ("session_id", "label", "label_source", "source", "run_id", "user", "src_ip", "started_epoch", "mode",
              "n_commands", "fixture", "framework", "model", "typist")
TYPISTS_NAME = "typists.csv"         # session_id,typist: who typed a human session (t1, t2, ...; never a name)
TYPIST_ID = re.compile(r"^t\d+$")
AGENT_FRAMEWORKS = ("hackingbuddygpt", "mini-swe-agent")
RUN_FIXES_NAME = "run_fixes.csv"     # session_id,run_id,reason: a frozen row matched to the wrong run (bad clock)
EXCLUDED_NAME = "excluded.csv"       # session_id,reason: connection tests and other non-data sessions
ACCOUNT_LABELS = {"intruder": "human", "deploy": "human", "testuser": "script", "agentlab": "ai_agent"}
ACCOUNT_LABELS_FROM = 1796169600.0   # 2026-12-02 03:00 UTC+3 (after the last connection test, before the
                                     # Block 3 deploy): account labels apply from here on
LEGACY_JOBS_TOOL = "owner_jobs"      # the owner's scripted admin jobs (v1 "owner"): automation, so script


def read_ledger(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue                # half-written line after a crash
    return rows


def _valid_runs(ledger):
    runs = []
    for r in ledger:
        try:
            label, user, t0, t1 = r["label"], r["user"], float(r["t_start"]), float(r["t_end"])
        except (KeyError, TypeError, ValueError, IndexError):
            continue
        if label == "owner":             # v1 class: only the scripted owner jobs carry over (as script)
            label = "script" if str(r.get("tool", "")).startswith(LEGACY_JOBS_TOOL) else None
        if isinstance(label, str) and label in CLASSES and math.isfinite(t0) and math.isfinite(t1) and t0 <= t1:
            runs.append((label, user, t0, t1, str(r.get("run_id", ""))))
    return runs


def _hits(session, runs, window):
    return [r for r in runs if r[1] == session.user and r[2] - window <= session.started_epoch <= r[3] + window]


def account_label(session):
    """(label, "account") for a session of a lab account that started after the cut-over, else (None, "").
    A human account's exec session (ssh host cmd, scp, a cron job) is automation, not a person typing: no label."""
    label = ACCOUNT_LABELS.get(session.user)
    if label is None or session.started_epoch < ACCOUNT_LABELS_FROM:
        return None, ""
    if label == "human" and session.mode != "pty":
        return None, ""
    return label, "account"


def read_excluded(sessions_dir):
    """{session_id: reason} from excluded.csv; no file -> {}."""
    try:
        with open(os.path.join(sessions_dir, EXCLUDED_NAME), newline="", encoding="utf-8") as f:
            return {r["session_id"]: r.get("reason", "") for r in csv.DictReader(f) if r.get("session_id")}
    except FileNotFoundError:
        return {}


def framework_of(tool):
    """Ledger tool string -> (framework, model). Agents: "<framework>:<backend>:<model>[:pN|:mN]"; anything else
    has no model. Block 5 holds out by both."""
    if not tool:
        return "", ""
    parts = tool.split(":")
    framework = parts[0].lower()
    if framework in AGENT_FRAMEWORKS and len(parts) > 2:
        return framework, re.sub(r":[pm]\d+$", "", ":".join(parts[2:]))
    return framework, ""


def read_typists(sessions_dir):
    """{session_id: typist id} from typists.csv; no file -> {}. Ids only, so no name ever reaches the repo."""
    path = os.path.join(sessions_dir, TYPISTS_NAME)
    try:
        with open(path, newline="", encoding="utf-8") as f:
            rows = [r for r in csv.DictReader(f) if r.get("session_id")]
    except FileNotFoundError:
        return {}
    for r in rows:
        if not TYPIST_ID.match(r.get("typist", "")):
            raise ValueError(f"{path}: typist {r.get('typist')!r} for {r['session_id']} is not an id like t1")
    return {r["session_id"]: r["typist"] for r in rows}


def read_run_fixes(sessions_dir):
    """{session_id: run_id} from run_fixes.csv; no file -> {}. Labels never change here, only the run id (and with it
    framework/model and the training group), and each row carries the evidence in its reason."""
    try:
        with open(os.path.join(sessions_dir, RUN_FIXES_NAME), newline="", encoding="utf-8") as f:
            return {r["session_id"]: r["run_id"] for r in csv.DictReader(f) if r.get("session_id")}
    except FileNotFoundError:
        return {}


def run_of(session, ledger, window=WINDOW_S):
    """The ledger run a session belongs to: the latest matching run that started before the session
    (back-to-back runs overlap inside the +-window), else the closest one. "" when no run matches.
    Training groups by this id so sessions of one run never land on both sides of a split."""
    hits = _hits(session, _valid_runs(ledger), window)
    if not hits:
        return ""
    before = [r for r in hits if r[2] <= session.started_epoch]
    best = max(before, key=lambda r: r[2]) if before else min(hits, key=lambda r: abs(r[2] - session.started_epoch))
    return best[4]


def _contained(sessions, runs, shift):
    """How many sessions start inside exactly one run of their user once the runs are moved by shift."""
    n = 0
    for s in sessions:
        k = sum(1 for r in runs if r[1] == s.user and r[2] + shift <= s.started_epoch <= r[3] + shift)
        n += k == 1
    return n


def estimate_offset(sessions, ledger, lo=-30.0, hi=30.0, step=0.05, prefer=None):
    """Alignment shift (seconds) to add to ledger times so each session starts inside exactly one run.

    The ledger is written with the attacker's clock (Kali has no NTP); sessions carry the victim's.
    Containment cannot tell clock skew from SSH connect delay, so the result is a shift, not a clock
    reading: 0 when 0 already works (clocks agree), else the middle of the best range (most margin)."""
    if prefer is None:
        prefer = min(max(0.0, lo), hi)            # 0, or the measured skew in the middle of a narrow search
    runs = _valid_runs(ledger)
    users = {r[1] for r in runs}
    sessions = [s for s in sessions if s.user in users]
    if not sessions or not runs:
        return round(prefer, 2)
    grid = [lo + k * step for k in range(int(round((hi - lo) / step)) + 1)]
    scores = [_contained(sessions, runs, x) for x in grid]
    best = max(scores)
    if best == 0 or _contained(sessions, runs, prefer) == best:
        return round(prefer, 2)
    # contiguous ranges of best shifts; take the one nearest the preferred value, then its middle
    ranges, cur = [], []
    for x, sc in zip(grid, scores):
        if sc == best:
            cur.append(x)
        elif cur:
            ranges.append(cur)
            cur = []
    if cur:
        ranges.append(cur)
    near = min(ranges, key=lambda xs: min(abs(xs[0] - prefer), abs(xs[-1] - prefer)))
    return round((near[0] + near[-1]) / 2, 2)


def align_ledger(sessions, ledger, gap=1800.0, skew=None):
    """Align one ledger file batch by batch (runs more than `gap` s apart): the attacker clock drifts.
    skew = measured (victim clock - ledger clock) in seconds; the search then stays near it, because
    evenly spaced runs also fit a shift of one whole run period. Without it the search is wide.
    Returns (aligned rows, [(user, batch start, n runs, shift), ...])."""
    lo, hi = (-30.0, 30.0) if skew is None else (skew - SKEW_SEARCH_S, skew + SKEW_SEARCH_S)
    good = sorted((r for r in ledger if _valid_runs([r])), key=lambda r: float(r["t_start"]))
    batches = []
    # per user too: bots (testuser) and agents (agentlab) run at the same time with different connect delays
    for user in sorted({r["user"] for r in good}):
        cur = []
        for r in (x for x in good if x["user"] == user):
            if cur and float(r["t_start"]) - float(cur[-1]["t_end"]) > gap:
                batches.append(cur)
                cur = []
            cur.append(r)
        if cur:
            batches.append(cur)
    out, report = [], []
    for b in batches:
        t0, t1 = float(b[0]["t_start"]) - 60, max(float(r["t_end"]) for r in b) + 60
        near = [s for s in sessions if t0 - 60 <= s.started_epoch <= t1 + 60]
        shift = estimate_offset(near, b, lo=lo, hi=hi, prefer=0.0 if skew is None else skew)
        out += shift_ledger(b, shift)
        report.append((b[0]["user"], float(b[0]["t_start"]), len(b), shift))
    return out, report


def shift_ledger(ledger, shift):
    """Ledger rows with t_start/t_end moved by shift (rows that are not valid runs are kept as they are)."""
    out = []
    for r in ledger:
        try:
            out.append(dict(r, t_start=float(r["t_start"]) + shift, t_end=float(r["t_end"]) + shift))
        except (KeyError, TypeError, ValueError):
            out.append(r)
    return out


def clock_offset(sessions, ledger, window=WINDOW_S):
    """Median of (session start - nearest matching run start) over ledger-matched sessions, or None."""
    runs = _valid_runs(ledger)
    offsets = []
    for s in sessions:
        hits = _hits(s, runs, window)
        if hits:
            offsets.append(min((s.started_epoch - r[2] for r in hits), key=abs))
    return statistics.median(offsets) if offsets else None


def fixture_name(session_id):
    return re.sub(r"[^A-Za-z0-9._-]", "_", session_id) + ".json"


def _read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        r = csv.DictReader(f)
        return list(r.fieldnames or []), list(r)


def _write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows({k: r.get(k, "") for k in CSV_FIELDS} for r in rows)


def write_labelled(rows, out_dir):
    """Write out_dir/labels.csv. A row with "session" (a Session) gets its fixture saved and its csv fields filled
    from the session; a row without it (a frozen csv row, "fixture" set) is kept exactly. Returns the csv path."""
    os.makedirs(out_dir, exist_ok=True)
    used = {r["fixture"] for r in rows if "session" not in r}
    out = []
    for r in rows:
        if "session" not in r:
            out.append(r)
            continue
        s = dataclasses.replace(r["session"], label=r["label"])
        name, n = fixture_name(s.session_id), 1
        while name in used:                       # two ids that sanitise to the same file name
            n += 1
            name = fixture_name(s.session_id)[: -len(".json")] + f"~{n}.json"
        used.add(name)
        save_fixture(s, os.path.join(out_dir, name))
        out.append({"session_id": s.session_id, "label": s.label, "label_source": r["label_source"],
                    "source": r["source"], "run_id": r["run_id"], "user": s.user, "src_ip": s.src_ip,
                    "started_epoch": f"{s.started_epoch:.3f}", "mode": s.mode, "n_commands": len(s.commands),
                    "fixture": name, "framework": r.get("framework", ""), "model": r.get("model", ""),
                    "typist": r.get("typist", "")})
    out.sort(key=lambda r: float(r["started_epoch"]))
    path = os.path.join(out_dir, CSV_NAME)
    _write_csv(path, out)
    return path


def migrate_v1(sessions_dir, ledger_paths):
    """One-off: a v1 labels.csv (4 classes, no label_source) -> v2. owner rows from the scripted owner jobs become
    script ("ledger:owner_jobs"); excluded rows and their fixtures are removed; every other row keeps its label
    ("ledger"). A v2 file is left as it is. Returns {label: count}."""
    path = os.path.join(sessions_dir, CSV_NAME)
    fields, rows = _read_csv(path)
    if "label_source" in fields:
        return dict(collections.Counter(r["label"] for r in rows))
    excluded = read_excluded(sessions_dir)
    tools = {str(r["run_id"]): str(r.get("tool", "")) for p in ledger_paths for r in read_ledger(p)
             if isinstance(r, dict) and r.get("run_id")}
    out = []
    for r in rows:
        fixture = os.path.join(sessions_dir, r["fixture"])
        if r["session_id"] in excluded:
            if os.path.exists(fixture):
                os.remove(fixture)
            continue
        label, source = r["label"], "ledger"
        if label == "owner":
            if not tools.get(r["run_id"], "").startswith(LEGACY_JOBS_TOOL):
                raise ValueError(f"v1 owner session {r['session_id']} is not an {LEGACY_JOBS_TOOL} run: "
                                 f"label it by hand or list it in {EXCLUDED_NAME}")
            label, source = "script", "ledger:" + LEGACY_JOBS_TOOL
            save_fixture(dataclasses.replace(load_fixture(fixture), label=label), fixture)
        out.append(dict(r, label=label, label_source=source, source="lab"))
    _write_csv(path, out)
    return dict(collections.Counter(r["label"] for r in out))


def _load_inputs(rec_dirs, fixture_globs):
    by_id = {}
    for d in rec_dirs:
        for s in load_dir(d):
            by_id[s.session_id] = s
    for pattern in fixture_globs:
        for p in glob.glob(pattern):
            try:
                s = load_fixture(p)
            except (OSError, ValueError, TypeError, KeyError):
                continue
            by_id.setdefault(s.session_id, s)       # a fresh recording beats an old fixture
    return sorted(by_id.values(), key=lambda s: s.started_epoch)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rec-dir", action="append", default=[], help="recording directory (repeatable)")
    p.add_argument("--fixtures", action="append", default=[], help="glob of existing fixture JSON files")
    p.add_argument("--ledger", action="append", default=[], help="ledger.jsonl, for run ids only (repeatable)")
    p.add_argument("--out", required=True, help="where labelled fixtures and labels.csv go")
    p.add_argument("--clock-skew", action="append", default=[], metavar="LEDGER=SECONDS",
                   help="measured victim clock minus that ledger's clock (repeatable)")
    p.add_argument("--migrate-v1", action="store_true", help="convert a v1 labels.csv in --out to v2, then stop")
    a = p.parse_args(argv)

    for path in a.ledger + a.rec_dir:
        if not os.path.exists(path):
            p.error(f"not found: {path}")
    if a.migrate_v1:
        here = os.path.dirname(os.path.abspath(__file__))
        ledgers = a.ledger or sorted(glob.glob(os.path.join(here, "..", "attacker", "ledger*.jsonl")))
        counts = migrate_v1(a.out, ledgers)
        print(f"migrated {os.path.join(a.out, CSV_NAME)}: " + "  ".join(f"{c}={n}" for c, n in sorted(counts.items())))
        return 0

    csv_path = os.path.join(a.out, CSV_NAME)
    frozen = []
    if os.path.exists(csv_path):
        fields, frozen = _read_csv(csv_path)
        if "label_source" not in fields:
            sys.exit(f"{csv_path} is a v1 file (no label_source column): run with --migrate-v1 first")
    excluded = read_excluded(a.out)
    sessions = _load_inputs(a.rec_dir, a.fixtures)
    skews = {}
    for item in a.clock_skew:
        lpath, _, sec = item.rpartition("=")
        try:
            skews[os.path.normcase(os.path.abspath(lpath))] = float(sec)
        except ValueError:
            p.error(f"--clock-skew wants LEDGER=SECONDS, got {item!r}")
    ledger, report = [], []
    for path in a.ledger:                         # each ledger file has its own clock (Kali, desktop, ...)
        skew = skews.get(os.path.normcase(os.path.abspath(path)))
        rows, rep = align_ledger(sessions, read_ledger(path), skew=skew)
        ledger += rows
        report += [(path, *x) for x in rep]

    # excluded ids leave labels.csv (and their fixtures) even when they were written before; account rows are
    # re-derived when a recording is present (it may have grown since); ledger rows are frozen for good
    present = {s.session_id for s in sessions}
    keep = []
    for r in frozen:
        drop = r["session_id"] in excluded or (r["label_source"] == "account" and r["session_id"] in present)
        if not drop:
            keep.append(r)
        elif r["session_id"] in excluded and os.path.exists(os.path.join(a.out, r["fixture"])):
            os.remove(os.path.join(a.out, r["fixture"]))
    frozen = keep
    known = {r["session_id"] for r in frozen}
    new, left, skipped = [], [], []
    for s in sessions:
        if s.session_id in known:
            continue
        if s.session_id in excluded:
            skipped.append(s)
            continue
        label, source = account_label(s)
        if label is None:
            left.append(s)
            continue
        new.append({"session": s, "label": label, "label_source": source, "source": "lab",
                    "run_id": run_of(s, ledger, ALIGNED_WINDOW_S)})
    tools = {str(r["run_id"]): str(r.get("tool", "")) for lp in a.ledger for r in read_ledger(lp)
             if isinstance(r, dict) and r.get("run_id")}
    typists = read_typists(a.out)
    fixes = read_run_fixes(a.out)
    for r in frozen:
        r["run_id"] = fixes.get(r["session_id"], r["run_id"])
    for r in frozen + new:
        sid = r["session"].session_id if "session" in r else r["session_id"]
        r["framework"], r["model"] = framework_of(tools.get(r["run_id"], ""))
        r["typist"] = typists.get(sid, "")
    path = write_labelled(frozen + new, a.out)

    _, rows = _read_csv(path)
    counts = {c: sum(1 for r in rows if r["label"] == c) for c in CLASSES}
    sources = collections.Counter(r["label_source"] for r in rows)
    print(f"{len(rows)} labelled ({len(new)} new) -> {path}")
    print("  " + "  ".join(f"{c}={n}" for c, n in counts.items()) + "   label_source: " +
          "  ".join(f"{k}={v}" for k, v in sorted(sources.items())))
    for lpath, user, t0, n, shift in report:
        warn = "  (large: sync the VM clocks)" if abs(shift) > 10 else ""
        print(f"  {os.path.basename(lpath)} {user} batch from {t0:.0f} ({n} runs): ledger shifted {shift:+.2f} s{warn}")
    for s in skipped:
        print(f"  excluded: {s.session_id} ({excluded[s.session_id]})")
    if left:
        print(f"  {len(left)} unlabelled (not saved):")
        for s in left:
            print(f"    {s.session_id}  user={s.user} ip={s.src_ip} start={s.started_epoch:.1f} cmds={len(s.commands)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
