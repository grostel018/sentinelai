"""
dataset_stats.py — describe the labelled session set: writes docs/dataset.md and docs/figures/dataset_gaps.png.

Reads victim/logs/sessions/labels.csv and the fixtures it lists. Reports count per class against the
spec targets, distinct days per class, sessions per day, commands per session (mean / median) and the
gap between consecutive commands (t_start[i+1] - t_start[i]) per class. Every number in the report
comes from here; rerun after each collection round.

    python victim/dataset_stats.py                       # defaults below
    python victim/dataset_stats.py --sessions victim/logs/sessions --out docs/dataset.md
    python victim/dataset_stats.py --strict              # exit 1 while a Block 4 target is unmet

Block 4 adds: AI sessions per framework and model, human sessions per typist, the external held-out sets
(victim/logs/external/*), a target check and the data limits that go into the report.

The figure needs matplotlib (desktop only); without it the markdown is still written.
"""

import argparse
import collections
import csv
import datetime as dt
import os
import re
import statistics
import sys

from label_sessions import CSV_NAME
from sessions import CLASSES, load_fixture

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DEFAULT_SESSIONS = os.path.join(HERE, "logs", "sessions")
DEFAULT_OUT = os.path.join(REPO, "docs", "dataset.md")
FIGURE_NAME = "dataset_gaps.png"
TZ = dt.timezone(dt.timedelta(hours=3))      # lab clock (Turkey, UTC+3); used only to bucket days
TARGETS = {"script": (40, None), "human": (6, None), "ai_agent": (75, None)}   # human = owner + intruder, typed
TOTAL_TARGET = 100
MIN_HUMAN_DAYS = 3
MIN_OWNER_HUMAN = 3           # typed human sessions from the owner account (deploy)
MIN_TYPISTS = 1               # the student types alone (decided 2026-12-02); unseen people come from the external sets
MIN_FRAMEWORKS = 2
SECOND_FRAMEWORK = "mini-swe-agent"
MIN_SECOND_FRAMEWORK = 24
MIN_CROSSED_CLOUD = 2         # cloud models (ids with a provider path) run in both frameworks
MIN_EXTERNAL_BOTS = 200
MIN_EXTERNAL_HUMAN_SETS = 2
EXTERNAL_ROOT = os.path.join(HERE, "logs", "external")
LICENCE_RE = re.compile(r"licence \*\*([^*]+)\*\*")
LIMITS = (
    "All AI sessions were made in our lab, by two agent frameworks we ran with our own task prompts; real-world AI "
    "attackers may behave differently.",
    "The external bot sessions are not labelled at the source; we assume honeypot SSH sessions are automated, so a few "
    "may be people.",
    "External sessions have command times only (no keystrokes, emulated or unknown output), so only timing and command "
    "features can be tested on them; Durand timestamps have 1 s resolution.",
    "Lab human sessions come from a few beginner typists (the student and friends, ids under 'Typists'), and the "
    "first friend's commands follow a list we gave them (their typing is their own); claims about unseen people rest "
    "on the two external human sets.",
    "Only free models were used; frontier models may make fewer errors and move faster.",
)
COLORS = {"script": "#eb6834", "human": "#1baf7a", "ai_agent": "#eda100"}


def load_labelled(sessions_dir):
    out = []
    with open(os.path.join(sessions_dir, CSV_NAME), newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            s = load_fixture(os.path.join(sessions_dir, row["fixture"]))
            if s.label in CLASSES:
                out.append(s)
    return out


def load_rows(sessions_dir):
    """{session_id: labels.csv row}: framework, model, typist and the rest of the metadata."""
    with open(os.path.join(sessions_dir, CSV_NAME), newline="", encoding="utf-8") as f:
        return {r["session_id"]: r for r in csv.DictReader(f)}


def load_external(root):
    """One summary per external set (a directory with labels.csv): name, label, sessions, commands, licence."""
    out = []
    if not os.path.isdir(root):
        return out
    for name in sorted(os.listdir(root)):
        path = os.path.join(root, name, CSV_NAME)
        if not os.path.exists(path):
            continue
        with open(path, newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        licence = ""
        try:
            with open(os.path.join(root, name, "SOURCE.md"), encoding="utf-8") as f:
                m = LICENCE_RE.search(f.read())
                licence = m.group(1) if m else ""
        except FileNotFoundError:
            pass
        label = collections.Counter(r["label"] for r in rows).most_common(1)[0][0] if rows else ""
        out.append({"name": name, "label": label, "sessions": len(rows),
                    "commands": sum(int(r.get("n_commands") or 0) for r in rows), "licence": licence})
    return out


def label_sources(sessions_dir):
    """{label_source: count} from labels.csv."""
    with open(os.path.join(sessions_dir, CSV_NAME), newline="", encoding="utf-8") as f:
        return dict(sorted(collections.Counter(r.get("label_source", "") for r in csv.DictReader(f)).items()))


def _day(epoch):
    return dt.datetime.fromtimestamp(epoch, TZ).date().isoformat()


def _summary(values):
    if not values:
        return {"n": 0, "mean": None, "median": None, "p10": None, "p90": None, "min": None, "max": None}
    v = sorted(values)
    pct = (lambda q: v[min(len(v) - 1, int(q * (len(v) - 1) + 0.5))])
    return {"n": len(v), "mean": statistics.fmean(v), "median": statistics.median(v),
            "p10": pct(0.10), "p90": pct(0.90), "min": v[0], "max": v[-1]}


def compute(sessions, sources=None, meta=None, external=None):
    by = {c: [s for s in sessions if s.label == c] for c in CLASSES}
    gaps = {c: [round(b.t_start - a.t_start, 6) for s in by[c] for a, b in zip(s.commands, s.commands[1:])]
            for c in CLASSES}
    per_day = {}
    for s in sessions:
        per_day.setdefault(_day(s.started_epoch), {c: 0 for c in CLASSES})[s.label] += 1
    return {
        "total": len(sessions),
        "counts": {c: len(by[c]) for c in CLASSES},
        "days": {c: len({_day(s.started_epoch) for s in by[c]}) for c in CLASSES},
        "modes": {c: {m: sum(1 for s in by[c] if s.mode == m) for m in ("pty", "exec")} for c in CLASSES},
        "cmds": {c: _summary([len(s.commands) for s in by[c]]) for c in CLASSES},
        "gaps": gaps,
        "gap_stats": {c: _summary(gaps[c]) for c in CLASSES},
        "per_day": dict(sorted(per_day.items())),
        "by_user": {u: {c: sum(1 for s in sessions if s.user == u and s.label == c) for c in CLASSES}
                    for u in sorted({s.user for s in sessions})},
        "typed_human_by_user": dict(collections.Counter(s.user for s in by["human"] if s.mode == "pty")),
        "label_sources": dict(sources or {}),
        "frameworks": _frameworks(by["ai_agent"], meta or {}),
        "typists": _typists(by["human"], meta or {}),
        "external": list(external or []),
    }


def _frameworks(agents, meta):
    out = {}
    for s in agents:
        m = meta.get(s.session_id, {})
        cell = out.setdefault(m.get("framework") or "unknown", {}).setdefault(m.get("model") or "unknown",
                                                                             {"n": 0, "pty": 0, "exec": 0})
        cell["n"] += 1
        cell[s.mode] = cell.get(s.mode, 0) + 1
    return {fw: dict(sorted(models.items())) for fw, models in sorted(out.items())}


def _typists(humans, meta):
    out = {}
    for s in humans:
        t = meta.get(s.session_id, {}).get("typist") or "unknown"
        row = out.setdefault(t, {"n": 0, "days": set(), "deploy": 0, "intruder": 0})
        row["n"] += 1
        row["days"].add(_day(s.started_epoch))
        if s.user in ("deploy", "intruder"):
            row[s.user] += 1
    return {t: dict(r, days=len(r["days"])) for t, r in sorted(out.items())}


def check_targets(st):
    """One message per unmet Block 4 target; [] when every target is met."""
    msgs = []
    for c in CLASSES:
        if st["counts"][c] < TARGETS[c][0]:
            msgs.append(f"{c}: {st['counts'][c]} sessions, target {_target_text(c)}")
    if st["days"]["human"] < MIN_HUMAN_DAYS:
        msgs.append(f"human: sessions on {st['days']['human']} day(s), target >= {MIN_HUMAN_DAYS}")
    from_deploy = st["typed_human_by_user"].get("deploy", 0)
    if from_deploy < MIN_OWNER_HUMAN:
        msgs.append(f"human: {from_deploy} typed sessions from deploy, target >= {MIN_OWNER_HUMAN}")
    typists = [t for t in st["typists"] if t != "unknown"]
    if len(typists) < MIN_TYPISTS:
        msgs.append(f"human: {len(typists)} typist(s), target >= {MIN_TYPISTS}")
    fws = {fw: models for fw, models in st["frameworks"].items() if fw != "unknown"}
    if len(fws) < MIN_FRAMEWORKS:
        msgs.append(f"ai_agent: {len(fws)} framework(s), target >= {MIN_FRAMEWORKS}")
    second = sum(c["n"] for c in fws.get(SECOND_FRAMEWORK, {}).values())
    if second < MIN_SECOND_FRAMEWORK:
        msgs.append(f"ai_agent: {second} {SECOND_FRAMEWORK} sessions, target >= {MIN_SECOND_FRAMEWORK}")
    seen = collections.defaultdict(set)
    for fw, models in fws.items():
        for model in models:
            if "/" in model:
                seen[model].add(fw)
    crossed = sorted(m for m, f in seen.items() if len(f) >= 2)
    if len(crossed) < MIN_CROSSED_CLOUD:
        msgs.append(f"ai_agent: {len(crossed)} cloud model(s) in both frameworks ({', '.join(crossed) or 'none'}), "
                    f"target >= {MIN_CROSSED_CLOUD}")
    bots = sum(e["sessions"] for e in st["external"] if e["label"] == "script")
    if bots < MIN_EXTERNAL_BOTS:
        msgs.append(f"external bot sessions: {bots}, target >= {MIN_EXTERNAL_BOTS}")
    human_sets = sum(1 for e in st["external"] if e["label"] == "human" and e["sessions"])
    if human_sets < MIN_EXTERNAL_HUMAN_SETS:
        msgs.append(f"external human sets: {human_sets}, target {MIN_EXTERNAL_HUMAN_SETS}")
    return msgs


def _f(x, nd=2):
    return "–" if x is None else f"{x:.{nd}f}"


def _target_text(c):
    lo, hi = TARGETS[c]
    return f"{lo}–{hi}" if hi else f"{lo}+"


def render(st, figure=FIGURE_NAME):
    short = [c for c in CLASSES if st["counts"][c] < TARGETS[c][0]]
    lines = [
        "# Dataset: labelled SSH sessions",
        "",
        "Generated by `python victim/dataset_stats.py` from `victim/logs/sessions/labels.csv`. Do not edit by hand.",
        "",
        f"**{st['total']} labelled sessions** (target {TOTAL_TARGET}+). "
        + (f"Classes below target: {', '.join(short)}." if short else "Every class meets its target."),
        "",
        "## Sessions per class",
        "",
        "| Class | Sessions | Target | Days | pty | exec |",
        "|---|---|---|---|---|---|",
    ]
    for c in CLASSES:
        m = st["modes"][c]
        lines.append(f"| {c} | {st['counts'][c]} | {_target_text(c)} | {st['days'][c]} | {m['pty']} | {m['exec']} |")
    lines.append("")
    if st["total"] < TOTAL_TARGET:
        lines.append(f"Total is below target ({st['total']} of {TOTAL_TARGET}).")
    if st["modes"]["human"]["pty"] == 0:             # the class that needs a person at the keyboard
        lines.append("human has no typed (pty) sessions yet: scripted exec sessions do not stand in for a person typing.")
    typed = st["typed_human_by_user"]
    lines.append(f"human: {sum(typed.values())} typed sessions (deploy {typed.get('deploy', 0)}, intruder "
                 f"{typed.get('intruder', 0)}) on {st['days']['human']} day(s); target {TARGETS['human'][0]}+ on "
                 f"≥ {MIN_HUMAN_DAYS} days, ≥ {MIN_OWNER_HUMAN} from deploy")
    if st["label_sources"]:
        lines.append("")
        lines.append("Label source: " + ", ".join(f"{k} {v}" for k, v in st["label_sources"].items()))
    lines += ["", "## Sessions per account", "", "| Account | " + " | ".join(CLASSES) + " |",
              "|---|" + "---|" * len(CLASSES)]
    for user, cnt in st["by_user"].items():
        lines.append(f"| {user} | " + " | ".join(str(cnt[c]) for c in CLASSES) + " |")
    lines += ["", "## Commands per session", "", "| Class | Mean | Median | Min | Max |", "|---|---|---|---|---|"]
    for c in CLASSES:
        s = st["cmds"][c]
        lines.append(f"| {c} | {_f(s['mean'], 1)} | {_f(s['median'], 1)} | {_f(s['min'], 0)} | {_f(s['max'], 0)} |")
    lines += ["", "## Gap between consecutive commands (seconds)", "",
              "| Class | Gaps | P10 | Median | Mean | P90 |", "|---|---|---|---|---|---|"]
    for c in CLASSES:
        g = st["gap_stats"][c]
        lines.append(f"| {c} | {g['n']} | {_f(g['p10'])} | {_f(g['median'])} | {_f(g['mean'])} | {_f(g['p90'])} |")
    if figure:
        lines += ["", f"![Gap distribution per class](figures/{figure})"]
    lines += ["", "## Sessions per day (UTC+3)", "", "| Day | " + " | ".join(CLASSES) + " |",
              "|---|" + "---|" * len(CLASSES)]
    for day, cnt in st["per_day"].items():
        lines.append(f"| {day} | " + " | ".join(str(cnt[c]) for c in CLASSES) + " |")
    lines += ["", "## Frameworks and models", "", "ai_agent sessions per agent framework and model (Block 5 holds out "
              "each in turn).", "", "| Framework | Model | Sessions | pty | exec |", "|---|---|---|---|---|"]
    for fw, models in st["frameworks"].items():
        for model, c in models.items():
            lines.append(f"| {fw} | {model} | {c['n']} | {c.get('pty', 0)} | {c.get('exec', 0)} |")
    lines += ["", "## Typists", "", "Typed human sessions per typist (ids only, never names).", "",
              "| Typist | Sessions | Days | deploy | intruder |", "|---|---|---|---|---|"]
    for t, r in st["typists"].items():
        lines.append(f"| {t} | {r['n']} | {r['days']} | {r['deploy']} | {r['intruder']} |")
    lines += ["", "## External data (held out)", "", "Converted by `victim/external_data.py` into "
              "`victim/logs/external/<set>/`; not in the training set (sources and licences in each `SOURCE.md`).", "",
              "| Dataset | Label | Sessions | Commands | Licence |", "|---|---|---|---|---|"]
    for e in st["external"]:
        lines.append(f"| {e['name']} | {e['label']} | {e['sessions']} | {e['commands']} | {e['licence']} |")
    msgs = check_targets(st)
    lines += ["", "## Targets (Block 4)", ""]
    lines += [f"- not met: {m}" for m in msgs] if msgs else ["All Block 4 targets are met."]
    lines += ["", "## Limits", ""] + [f"- {x}" for x in LIMITS]
    return "\n".join(lines) + "\n"


def plot_gaps(st, path):
    """Horizontal box plot of command gaps per class on a log axis. Returns False if matplotlib is missing."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return False
    classes = [c for c in CLASSES if st["gaps"][c]]
    if not classes:
        return False
    fig, ax = plt.subplots(figsize=(7, 0.6 + 0.7 * len(classes)), dpi=150)
    data = [[max(g, 1e-3) for g in st["gaps"][c]] for c in classes]
    major, minor = (int(x) for x in matplotlib.__version__.split(".")[:2])
    horiz = {"orientation": "horizontal"} if (major, minor) >= (3, 10) else {"vert": False}
    bp = ax.boxplot(data, **horiz, widths=0.5, patch_artist=True, showfliers=True,
                    medianprops={"color": "#1a1a19", "linewidth": 2},
                    whiskerprops={"color": "#6b6a63", "linewidth": 1}, capprops={"color": "#6b6a63", "linewidth": 1},
                    flierprops={"marker": "o", "markersize": 3, "markerfacecolor": "#6b6a63",
                                "markeredgewidth": 0, "alpha": 0.5})
    for patch, c in zip(bp["boxes"], classes):
        patch.set(facecolor=COLORS[c], edgecolor="#fcfcfb", linewidth=2, alpha=0.9)
    ax.set_yticks(range(1, len(classes) + 1), [f"{c}  (n={len(st['gaps'][c])})" for c in classes])
    ax.invert_yaxis()
    ax.set_xscale("log")
    from matplotlib.ticker import FixedLocator, LogLocator, NullFormatter
    # Labels on whole decades only, written as readable durations; the 2x/5x steps stay as unlabelled minor
    # ticks. Labelling 1-2-5 on every decade made the labels overlap across six decades.
    decades = [1e-3, 1e-2, 1e-1, 1, 10, 100, 1000]
    lo, hi = min(min(d) for d in data), max(max(d) for d in data)
    shown = [t for t in decades if lo / 10 <= t <= hi * 10]
    names = {1e-3: "1 ms", 1e-2: "10 ms", 1e-1: "0.1 s", 1: "1 s", 10: "10 s", 100: "100 s", 1000: "1000 s"}
    ax.xaxis.set_major_locator(FixedLocator(shown))
    ax.set_xticklabels([names[t] for t in shown])
    ax.xaxis.set_minor_locator(LogLocator(base=10, subs=(2.0, 5.0)))
    ax.xaxis.set_minor_formatter(NullFormatter())
    ax.set_xlabel("seconds between consecutive commands (log scale)")
    ax.set_title("Command gap per class", loc="left", fontsize=11)
    ax.grid(axis="x", color="#e4e3dd", linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.set_facecolor("#fcfcfb")
    fig.patch.set_facecolor("#fcfcfb")
    fig.tight_layout()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fig.savefig(path)
    plt.close(fig)
    return True


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--sessions", default=DEFAULT_SESSIONS)
    p.add_argument("--out", default=DEFAULT_OUT)
    p.add_argument("--external", default=EXTERNAL_ROOT, help="directory of external held-out sets")
    p.add_argument("--strict", action="store_true", help="exit 1 while a Block 4 target is unmet")
    a = p.parse_args(argv)
    if not os.path.exists(os.path.join(a.sessions, CSV_NAME)):
        p.error(f"no {CSV_NAME} in {a.sessions}: run label_sessions.py first")
    st = compute(load_labelled(a.sessions), label_sources(a.sessions), meta=load_rows(a.sessions),
                 external=load_external(a.external))
    fig_path = os.path.join(os.path.dirname(os.path.abspath(a.out)), "figures", FIGURE_NAME)
    drew = plot_gaps(st, fig_path)
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        f.write(render(st, figure=FIGURE_NAME if drew else None))
    print(f"{st['total']} sessions -> {a.out}" + (f", {fig_path}" if drew else " (no figure: matplotlib missing or no gaps)"))
    msgs = check_targets(st)
    for m in msgs:
        print(f"  not met: {m}")
    return 1 if (a.strict and msgs) else 0


if __name__ == "__main__":
    sys.exit(main())
