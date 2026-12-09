#!/usr/bin/env python3
"""
ai_impact.py — what does the AI actually change? Run on the desktop (needs sklearn, matplotlib):

    python3 victim/ai_impact.py

Every test group (one source IP's activity) is replayed event by event through the LIVE
pipeline components (Detector, MLDetector, Responder), and the outcome is read three ways:

    rules      rules only (the system with --no-ml)
    advisory   rules decide; the ML also raises alerts and explanations but never blocks
    ai         rules decide clear-cut attacks; the AI blocks grey-zone anomalies when the
               classifier's P(attack) reaches the calibrated threshold (the default system)

Measured per mode: share of attacks detected and blocked (overall and per attack type), how
many attempts an attacker got before being stopped, and how many NORMAL users were blocked or
sent to review. Plus: leave-one-attack-type-out (is the AI only good at attacks it was trained
on?) and the real captured logs in victim/logs/.

Train seed 1, validation seed 2 (threshold), test seeds 10-14 — the same split as evaluate.py.
Writes docs/ai-impact.md and docs/eval/ai_impact.png.
"""

import os
import statistics

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

import ml
import ml_train
import synth
from detector import Detector
from features import training_vectors
from ml_detector import MLDetector
from parser import parse_line
from responder import Responder
from triage import facts_for, template_result

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "docs", "ai-impact.md")
IMG = os.path.join(HERE, "..", "docs", "eval", "ai_impact.png")
TEST_SEEDS = [10, 11, 12, 13, 14]
PER_TYPE = {"attack_each": 20, "benign_each": 40}
MODES = ("rules", "advisory", "ai")
LOAO_TYPES = ("ssh_stealth_bruteforce", "ssh_very_slow_bruteforce", "credential_stuffing")


def replay_group(group, model):
    """Feed one IP's events through the live components. Returns, per mode, the 1-based index of
    the event at which the IP was first detected / blocked (None = never), whether it was ever
    sent to review, and the first AI-decided incident (for the example explanation)."""
    det, mld = Detector(), (MLDetector(model) if model else None)
    rules_resp = Responder({"dry_run": True, "ai_decisions": False})
    ai_resp = Responder({"dry_run": True, "ai_block_prob": model.block_prob}) if model else None
    out = {m: {"detected": None, "blocked": None, "review": False} for m in MODES}
    example = None

    def mark(mode, key, i):
        if out[mode][key] is None:
            out[mode][key] = i

    for i, e in enumerate(sorted(group, key=lambda e: e.ts), 1):
        rule_incs = det.feed(e)
        ml_incs = mld.feed(e)[0] if mld else []
        for inc in rule_incs:
            blocks = rules_resp.respond(inc)["decision"] == "block"
            for m in MODES:
                mark(m, "detected", i)
                if blocks:
                    mark(m, "blocked", i)
        for inc in ml_incs:
            for m in ("advisory", "ai"):
                mark(m, "detected", i)
            rec = ai_resp.respond(inc)
            if rec["decision"] == "block":
                mark("ai", "blocked", i)
            elif rec["decision"] == "review":
                out["ai"]["review"] = True
            if example is None:
                example = (inc, rec)
        if all(out[m]["blocked"] for m in MODES):
            break
    return out, example


def run(model, seeds, only_types=None):
    """Replay every group of the given seeds. Returns a list of (type, label, n_events, outcome)."""
    rows, examples = [], {}
    for seed in seeds:
        groups, labels, types = synth.evaluation_dataset(seed=seed, **PER_TYPE)
        for g, lab, t in zip(groups, labels, types):
            if only_types and t not in only_types:
                continue
            outcome, ex = replay_group(g, model)
            rows.append((t, lab, len(g), outcome))
            if ex and t not in examples:
                examples[t] = ex
    return rows, examples


def pct(n, d):
    return f"{100 * n / d:.0f}%" if d else "—"


def summarise(rows):
    atk = [r for r in rows if r[1]]
    ben = [r for r in rows if not r[1]]
    s = {}
    for m in MODES:
        got = [r[3][m]["blocked"] - 1 if r[3][m]["blocked"] else r[2] for r in atk]  # attempts let through
        s[m] = {
            "detected": sum(r[3][m]["detected"] is not None for r in atk) / len(atk),
            "blocked": sum(r[3][m]["blocked"] is not None for r in atk) / len(atk),
            "attempts_median": statistics.median(got),
            "attempts_total": sum(got),
            "benign_blocked": sum(r[3][m]["blocked"] is not None for r in ben),
            "benign_alerted": sum(r[3][m]["detected"] is not None for r in ben),
            "benign_review": sum(r[3][m]["review"] for r in ben),
        }
    return s, len(atk), len(ben)


def per_type(rows):
    table = {}
    for t, lab, n, o in rows:
        if not lab:
            continue
        d = table.setdefault(t, {"n": 0, **{m: 0 for m in MODES}})
        d["n"] += 1
        for m in MODES:
            d[m] += o[m]["blocked"] is not None
    return table


def real_logs(model):
    """The real captures: per file, the outcome under rules-only and with the AI deciding."""
    files = {"slow-attack-real-01.log": "attack (real, slow enumeration)",
             "slow-bruteforce-demo.log": "attack (real, slow brute force)",
             "ssh-bruteforce-01.log": "attack (real Hydra run)",
             "benign-02.log": "benign (real human: wrong username + 4 password typos)"}
    # benign-01.log is left out: it is contaminated (44 of 50 lines overlap the brute-force log).
    out = []
    for name, what in files.items():
        path = os.path.join(HERE, "logs", name)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as f:
            events = [e for e in map(parse_line, f.read().splitlines()) if e]
        by_ip = {}
        for e in events:
            if e.src_ip:
                by_ip.setdefault(e.src_ip, []).append(e)
        for ip, g in by_ip.items():
            o, _ = replay_group(g, model)
            out.append((name, what, ip, len(g), o))
    return out


def outcome_text(o):
    if o["blocked"]:
        return f"blocked at event {o['blocked']}"
    if o.get("review"):
        return "sent to review"
    return f"alert at event {o['detected']}, not blocked" if o["detected"] else "no alert"


def chart(table):
    names = sorted(table, key=lambda t: (table[t]["rules"] / table[t]["n"], t))
    rules = [100 * table[t]["rules"] / table[t]["n"] for t in names]
    ai = [100 * table[t]["ai"] / table[t]["n"] for t in names]
    surface, ink, muted = "#fcfcfb", "#1f1f1e", "#6b6a63"
    c_rules, c_ai = "#eb6834", "#2a78d6"
    fig, ax = plt.subplots(figsize=(7.2, 3.8), dpi=150)
    y = range(len(names))
    h = 0.36
    ax.barh([i + h / 2 + 0.01 for i in y], rules, height=h, color=c_rules, label="Rules only")
    ax.barh([i - h / 2 - 0.01 for i in y], ai, height=h, color=c_ai, label="Rules + AI decisions")
    ax.set_yticks(list(y), [n.replace("_", " ") for n in names], color=ink, fontsize=9)
    ax.set_xlim(0, 100)
    ax.set_xlabel("Attacks blocked (%)", color=muted, fontsize=9)
    ax.set_title("Share of attacks blocked, by attack type (test seeds 10–14)", color=ink, fontsize=10, loc="left")
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("left", "bottom"):
        ax.spines[spine].set_color("#d6d5cf")
    ax.tick_params(colors=muted, labelsize=8)
    ax.grid(axis="x", color="#e8e7e2", lw=0.8)
    ax.set_axisbelow(True)
    for i, (rv, av) in enumerate(zip(rules, ai)):
        if rv == 0:   # a zero-length bar is invisible; say it
            ax.text(1, i + h / 2 + 0.01, "0%", va="center", fontsize=7.5, color=muted)
    ax.legend(frameon=False, fontsize=8, loc="lower left", bbox_to_anchor=(0, 1.0), ncol=2, labelcolor=ink)
    ax.set_title("Share of attacks blocked, by attack type (test seeds 10–14)", color=ink, fontsize=10,
                 loc="left", pad=22)
    fig.patch.set_facecolor(surface)
    ax.set_facecolor(surface)
    fig.tight_layout()
    fig.savefig(IMG, facecolor=surface)
    plt.close(fig)


def main():
    os.makedirs(os.path.dirname(IMG), exist_ok=True)
    model, _, _ = ml_train.train_full(seed=1)
    print(f"[impact] model trained; AI block threshold P(attack) >= {model.block_prob}")

    rows, examples = run(model, TEST_SEEDS)
    s, n_atk, n_ben = summarise(rows)
    table = per_type(rows)
    chart(table)
    print("[impact] test seeds done")

    # Leave-one-attack-type-out: retrain the classifier without one type, test on that type only.
    loao = []
    for held in LOAO_TYPES:
        data = [(v, l) for v, l in zip(*_labelled_without(held))]
        m2 = ml.Model(model.scaler, model.forest, model.threshold, model.feature_names, model.meta,
                      ml.train_classifier([v for v, _ in data], [l for _, l in data]), model.block_prob)
        r2, _ = run(m2, TEST_SEEDS, only_types={held, "benign"})
        atk = [r for r in r2 if r[1]]
        ben = [r for r in r2 if not r[1]]
        loao.append((held, sum(r[3]["ai"]["blocked"] is not None for r in atk), len(atk),
                     sum(r[3]["ai"]["detected"] is not None for r in atk),
                     sum(r[3]["ai"]["blocked"] is not None for r in ben), len(ben)))
        print(f"[impact] leave-out {held} done")

    real = real_logs(model)

    def mode_rows():
        label = {"rules": "Rules only", "advisory": "Rules + ML alerts (advisory)", "ai": "**Rules + AI decisions**"}
        return "\n".join(
            f"| {label[m]} | {s[m]['detected']:.0%} | {s[m]['blocked']:.0%} | {s[m]['attempts_median']:g} | "
            f"{s[m]['attempts_total']} | {s[m]['benign_alerted']} / {n_ben} | {s[m]['benign_review']} / {n_ben} | "
            f"{s[m]['benign_blocked']} / {n_ben} |" for m in MODES)

    def type_rows():
        return "\n".join(f"| {t} | {d['n']} | {pct(d['rules'], d['n'])} | {pct(d['ai'], d['n'])} |"
                         for t, d in sorted(table.items()))

    def loao_rows():
        return "\n".join(f"| {h} | {pct(d, n)} | {pct(b, n)} | {bb} / {nb} |" for h, b, n, d, bb, nb in loao)

    def real_rows():
        return "\n".join(f"| `{name}` | {what} | {ip} | {n} | {outcome_text(o['rules'])} | {outcome_text(o['ai'])} |"
                         for name, what, ip, n, o in real)

    ex_type = next((t for t in ("ssh_very_slow_bruteforce", "ssh_stealth_bruteforce") if t in examples), None)
    example_md = ""
    if ex_type:
        inc, rec = examples[ex_type]
        why = "\n".join(f"  - {f['label']}: **{f['value']:g}** (normal ≈ {f['typical']:g}, {f['z']:+.1f} spreads)"
                        for f in inc.factors)
        expl = template_result(inc.kind, facts_for(inc, rec))["summary"]
        example_md = f"""## 5. What the analyst sees — one AI decision, explained

A `{ex_type}` attacker from the test set. No rule fired. The anomaly detector flagged it, the classifier judged it, and the decision comes with its reasons:

- **Anomaly risk:** {inc.risk:.2f} · **P(attack):** {inc.attack_prob:.2f} (block threshold {model.block_prob})
- **Decision:** {rec['decision']} — {rec['reason']}
- **Why it looked abnormal** (features furthest from normal traffic):
{why}
- **Explanation** (built-in template; the LLM writes the same three parts when it is reachable):
  > {expl}
"""

    a, r = s["ai"], s["rules"]
    report = f"""# Skynet: synthetic AI-impact study

**Synthetic data.** This study is generated by `victim/ai_impact.py` from seeded synthetic traffic whose attack generators match the rules, so it is kept only as a labelled baseline and is never a headline result (self-review I8). Every test group (one source IP's activity) is replayed event by event through the live pipeline components. Train seed 1, validation seed 2 (block threshold), test seeds {', '.join(map(str, TEST_SEEDS))}: {n_atk} attack groups and {n_ben} benign groups the models never saw.

## The AI's job in Skynet

| Role | Component | What it adds over the rules |
|------|-----------|------------------------------|
| **Detect** | Isolation Forest, trained on normal traffic only | flags behaviour unlike normal traffic, including attacks too slow for any rule window (short 120 s window + long 900 s SSH-only window) |
| **Decide** | Random Forest, P(attack) | separates "unusual" from "malicious"; blocks only at P(attack) ≥ **{model.block_prob}** (calibrated on validation traffic), and only for {Responder().cfg['ai_ttl_seconds']} s, so a mistake undoes itself |
| **Explain** | feature attribution + LLM | every ML alert names the behaviours that made it abnormal; the LLM turns facts + decision into a three-part explanation |

## 1. Headline

| system | attacks detected | attacks blocked | attempts before stopped (median) | attempts let through (total) | normal users alerted | normal users sent to review | normal users blocked |
|--------|------------------|-----------------|----------------------------------|------------------------------|----------------------|-----------------------------|----------------------|
{mode_rows()}

*Reading it:* rules alone block {r['blocked']:.0%} of attacks; with the AI deciding, **{a['blocked']:.0%}**. The total number of attempts attackers got before being stopped falls from {r['attempts_total']} to **{a['attempts_total']}**. Advisory ML (alerts only) detects more but blocks nothing extra — detection without a decision does not stop anyone. Normal users wrongly blocked: **{a['benign_blocked']} of {n_ben}**; the unusual-but-normal ones go to human review instead.

## 2. Blocked, by attack type

![Attacks blocked by type](eval/ai_impact.png)

| attack type | n | rules only | rules + AI |
|-------------|---|------------|------------|
{type_rows()}

*Reading it:* the AI adds nothing where the rules already block everything, and takes over where they block nothing: stealth and very slow brute force, which no rule window can see. **Web recon is a policy change rather than a detection gain:** the rules detect scanning but are configured only to *monitor* it, because bursts of 404s can be harmless (for example a broken link). The AI blocks it briefly when the classifier is confident. This is a deliberate trade-off to discuss: the AI is stricter than the policy the rules were given.

## 3. Is the AI only good at attacks it was trained on? (leave-one-attack-type-out)

The classifier is retrained **without** one attack type, then tested on that type only. The anomaly detector never sees attacks in any case.

| attack type left out of training | still detected | still blocked by AI | normal users blocked |
|----------------------------------|----------------|---------------------|----------------------|
{loao_rows()}

*Reading it:* detection does not depend on having seen the attack (the detector learns "normal", not "attack"). Blocking does depend on the classifier, so an attack style it has never seen is more likely to land in **review** than be blocked automatically. That is the intended failure direction: the AI is cautious with what it does not know, and the human stays in the loop.

## 4. Real captured logs

| log | what it is | source IP | events | rules only | rules + AI |
|-----|-----------|-----------|--------|------------|------------|
{real_rows()}

{example_md}
## Limitations

- Test attacks are synthetic (reproducible by seed); real captures are few. The fast attack generators match the rules' design, so the rules look perfect on them — that is a property of the data.
- The classifier is trained on the same attack families it is tested on (different seeds); Section 3 is the honest check for unseen attack styles.
- **The typo-streak pattern was added after seeing a real log.** The first AI version blocked the real human typist in `benign-02.log` for 120 s, because the synthetic normal users only ever made one typo. A "typo streak" generator was then added to the classifier's training data only. The anomaly detector still treats repeated failures as unusual, which keeps it sensitive to slow guessing. So `benign-02.log` is no longer a blind test, and the stricter calibrated threshold that followed is part of the result.
- "Attempts" counts log events from the attacker until the block (a blocked IP's later traffic is dropped by the firewall and never reaches the logs).

Reproduce: `python3 victim/ai_impact.py`.
"""
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(report)
    print(f"[impact] wrote {OUT} and {IMG}")


def _labelled_without(held):
    groups, labels, types = synth.evaluation_dataset(seed=1)
    keep = [(g, l) for g, l, t in zip(groups, labels, types) if t != held]
    vecs, labs = [], []
    for g, l in keep:
        v = training_vectors([g], min_ssh=3 if l else 4)
        vecs += v
        labs += [l] * len(v)
    return vecs, labs


if __name__ == "__main__":
    main()
