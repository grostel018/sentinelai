"""
dashboard_api.py — read-only queries behind the Skynet dashboard (Block 7). Standard library only.

Every function takes an open sqlite3 connection (the dashboard opens it read-only) and returns plain
dicts/lists ready for JSON. Command text is attacker-controlled: it is returned unchanged and the page
shows it with textContent only.

Session numbers: n = 1-based rank of a session ordered by (started_epoch, session_id). Not the rowid,
because db.store_session uses INSERT OR REPLACE, which changes it.
"""

import json
import os

CLASSES = ("script", "human", "ai_agent")
MAX_LIST = 200


def _rows(conn, sql, *args):
    return [dict(r) for r in conn.execute(sql, args)]


def session_numbers(conn):
    """session_id -> n."""
    ids = [r[0] for r in conn.execute("SELECT session_id FROM sessions ORDER BY started_epoch, session_id")]
    return {sid: i + 1 for i, sid in enumerate(ids)}


MAX_SESSION_N = 2 ** 62     # SQLite integers are 64-bit: a larger OFFSET raised OverflowError (audit 2026-12-09)
REAL_BLOCK = "decision = 'block' AND COALESCE(detail, '') NOT LIKE 'dry run%'"   # a dry run never touched the firewall


def session_id_for(conn, n):
    if not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= MAX_SESSION_N:
        return None
    r = conn.execute("SELECT session_id FROM sessions ORDER BY started_epoch, session_id LIMIT 1 OFFSET ?",
                     (n - 1,)).fetchone()
    return r[0] if r else None


def _last_belief(conn, sid):
    r = conn.execute("SELECT script, human, ai_agent FROM beliefs WHERE session_id = ? ORDER BY idx DESC LIMIT 1",
                     (sid,)).fetchone()
    return dict(r) if r else None


def _top(belief):
    if not belief:
        return None, None
    cls = max(CLASSES, key=lambda c: belief[c] if belief[c] is not None else -1)
    return cls, belief[cls]


def _window_action(conn, s):
    if not s.get("window_id") or not s.get("verified"):
        return None
    r = conn.execute("SELECT action FROM ip_windows WHERE window_id = ?", (s["window_id"],)).fetchone()
    if not r:
        return None
    if r[0] == "block" and not conn.execute(f"SELECT 1 FROM actions WHERE window_id = ? AND {REAL_BLOCK}",
                                            (s["window_id"],)).fetchone():
        return "block (not acted)"     # assessed as block, but no firewall block was recorded for the window
    return r[0]


def sessions_list(conn):
    nums = session_numbers(conn)
    counts = {r[0]: r[1] for r in conn.execute("SELECT session_id, COUNT(*) FROM commands GROUP BY session_id")}
    out = []
    for s in _rows(conn, "SELECT session_id, user, src_ip, mode, started_epoch, verified, action, window_id"
                         " FROM sessions ORDER BY started_epoch DESC, session_id DESC LIMIT ?", MAX_LIST):
        cls, p = _top(_last_belief(conn, s["session_id"]))
        out.append({"n": nums[s["session_id"]], "session_id": s["session_id"], "user": s["user"],
                    "src_ip": s["src_ip"], "mode": s["mode"], "started_epoch": s["started_epoch"],
                    "n_commands": counts.get(s["session_id"], 0), "verified": s["verified"],
                    "action": _window_action(conn, s) or s["action"], "top_class": cls, "top_p": p})
    return out


def _decided_at(started_epoch, commands, at_epoch):
    """Largest command idx entered at or before the action; -1 if the action came before the first command."""
    done = [c["idx"] for c in commands
            if c["t_enter"] is not None and started_epoch is not None and started_epoch + c["t_enter"] <= at_epoch]
    return max(done) if done else -1


def session_detail(conn, n):
    sid = session_id_for(conn, n)
    if sid is None:
        return None
    s = dict(conn.execute("SELECT * FROM sessions WHERE session_id = ?", (sid,)).fetchone())
    hits = {}
    for h in conn.execute("SELECT command_index, kind FROM bait_hits WHERE session_id = ?", (sid,)):
        hits.setdefault(h["command_index"], []).append(h["kind"])
    commands, prev = [], None
    for c in conn.execute("SELECT idx, text, t_enter FROM commands WHERE session_id = ? ORDER BY idx", (sid,)):
        gap = None if prev is None or c["t_enter"] is None else c["t_enter"] - prev
        commands.append({"idx": c["idx"], "text": c["text"], "t_enter": c["t_enter"], "gap": gap,
                         "bait": hits.get(c["idx"], [])})
        prev = c["t_enter"]
    beliefs = []
    for b in conn.execute("SELECT idx, script, human, ai_agent, p_timing, cset FROM beliefs WHERE session_id = ?"
                          " ORDER BY idx", (sid,)):
        d = dict(b)
        d["cset"] = json.loads(d["cset"]) if d["cset"] else []
        beliefs.append(d)

    window = decision = selfcheck = effect = None
    if s.get("verified") and s.get("window_id"):
        w = conn.execute("SELECT window_id, n_sessions, action, reasons FROM ip_windows WHERE window_id = ?",
                         (s["window_id"],)).fetchone()
        if w:
            window = dict(w)
            window["reasons"] = json.loads(window["reasons"]) if window["reasons"] else []
        a = conn.execute(f"SELECT id, decision, ttl, at_epoch, reason FROM actions WHERE window_id = ?"
                         f" AND {REAL_BLOCK} ORDER BY at_epoch DESC, id DESC LIMIT 1",
                         (s["window_id"],)).fetchone()
        if a and window and window["action"] == "block":   # only when the window is still assessed as a block;
            # a window re-assessed to review/watch leaves a stale block row that is not this session's verdict
            decision = {"action_id": a["id"], "decision": a["decision"], "ttl": a["ttl"],
                        "at_epoch": a["at_epoch"], "reason": a["reason"],
                        "decided_at": _decided_at(s["started_epoch"], commands, a["at_epoch"])}
            c = conn.execute("SELECT ok, detail FROM selfchecks WHERE action_id = ? ORDER BY at_epoch DESC LIMIT 1",
                             (a["id"],)).fetchone()
            selfcheck = dict(c) if c else None
            e = conn.execute("SELECT commands_during, commands_after_expiry FROM block_effects WHERE action_id = ?",
                             (a["id"],)).fetchone()
            effect = dict(e) if e else None

    return {"n": n, "session_id": sid, "user": s["user"], "src_ip": s["src_ip"], "src_port": s["src_port"],
            "mode": s["mode"], "label": s["label"], "started_epoch": s["started_epoch"],
            "verified": s["verified"], "commands": commands, "beliefs": beliefs, "window": window,
            "decision": decision, "selfcheck": selfcheck, "block_effect": effect}


def attackers(conn):
    """One row per source address: how many sessions and commands it ran, which traps it touched, what the
    sessions looked like to the model, and Skynet's latest verdict on it. Most recently active first."""
    nums = session_numbers(conn)
    cmds = {r[0]: r[1] for r in conn.execute("SELECT session_id, COUNT(*) FROM commands GROUP BY session_id")}
    out = {}
    for s in _rows(conn, "SELECT session_id, src_ip, started_epoch, user FROM sessions ORDER BY started_epoch"):
        ip = s["src_ip"] or "?"
        a = out.setdefault(ip, {"ip": ip, "sessions": 0, "commands": 0, "first_epoch": s["started_epoch"],
                                "last_epoch": s["started_epoch"], "users": [], "bait": {},
                                "classes": {c: 0 for c in CLASSES}, "last_session_n": None})
        a["sessions"] += 1
        a["commands"] += cmds.get(s["session_id"], 0)
        a["last_epoch"] = max(a["last_epoch"] or 0, s["started_epoch"] or 0)
        a["last_session_n"] = nums[s["session_id"]]
        if s["user"] and s["user"] not in a["users"]:
            a["users"].append(s["user"])
        cls, _ = _top(_last_belief(conn, s["session_id"]))
        if cls:
            a["classes"][cls] += 1
    for r in conn.execute("SELECT s.src_ip, b.kind, COUNT(*) FROM bait_hits b JOIN sessions s"
                          " ON s.session_id = b.session_id GROUP BY s.src_ip, b.kind"):
        if r[0] in out:
            out[r[0]]["bait"][r[1]] = r[2]
    for a in out.values():
        w = conn.execute("SELECT action FROM ip_windows WHERE src_ip = ? ORDER BY end_epoch DESC LIMIT 1",
                         (a["ip"],)).fetchone()
        a["verdict"] = w[0] if w else None
        a["failed_logins"] = conn.execute("SELECT COUNT(*) FROM events WHERE src_ip = ? AND event_type IN"
                                          " ('ssh_auth_fail', 'ssh_invalid_user')", (a["ip"],)).fetchone()[0]
    return sorted(out.values(), key=lambda a: -(a["last_epoch"] or 0))


def decisions(conn, limit=MAX_LIST):
    """Every action Skynet took, newest first, with the proof that it worked: the self-check after a block
    and what the address did during and after it."""
    nums = session_numbers(conn)
    out = []
    for a in _rows(conn, "SELECT id, at_epoch, ip, decision, ttl, ok, reason, session_id FROM actions"
                         " ORDER BY at_epoch DESC, id DESC LIMIT ?", limit):
        c = conn.execute("SELECT ok, detail FROM selfchecks WHERE action_id = ? ORDER BY at_epoch DESC LIMIT 1",
                         (a["id"],)).fetchone()
        e = conn.execute("SELECT commands_during, commands_after_expiry FROM block_effects WHERE action_id = ?",
                         (a["id"],)).fetchone()
        a["selfcheck"] = dict(c) if c else None
        a["effect"] = dict(e) if e else None
        a["session_n"] = nums.get(a.pop("session_id"))
        out.append(a)
    return out


# ---- Results tab (Task 3): every value copied from docs/operator-results.json, nothing computed here ----

METRICS = ("accuracy", "precision_macro", "recall_macro", "f1_macro", "roc_auc_ovr_macro")
FIGURES = ("operator_models.png", "operator_confusion.png", "operator_importance.png", "operator_calibration.png",
           "dataset_gaps.png")
CALIBRATION = ("brier", "ece_top", "ece_classwise", "mean_confidence", "accuracy", "n_wrong", "n_wrong_confident",
               "n_bins")


def results_summary(path):
    """The numbers the Results tab shows. Raises FileNotFoundError when the results were never generated."""
    with open(path, encoding="utf-8") as f:
        r = json.load(f)
    models = {}
    for name, m in r["cv"].items():
        models[name] = {k: m[k] for k in METRICS if k in m}
        models[name]["ci95"] = m.get("ci95", {})
    kind = r["deployed"]["kind"]
    cal = (r.get("calibration") or {}).get(kind)       # older results files have none: the card is then hidden
    return {"calibration": {k: cal.get(k) for k in CALIBRATION} if isinstance(cal, dict) else None,
            "n": r["n"], "n_groups": r["n_groups"], "features": r["features"],
            "per_class": r["per_class"], "models": models,
            "deployed": {"kind": kind, "threshold": r["deployed"]["threshold"]},
            "pick_sentence": r["pick"]["sentence"],
            "confusion": {"kind": kind, "labels": list(CLASSES), "matrix": r["cv"][kind]["confusion"]},
            "safety": r["policy_replay"], "held_out_framework": r["held_out_framework"],
            "limits": r.get("limits", []), "min_commands": r["deployed"].get("min_commands"),
            "figures": [f for f in FIGURES if os.path.isfile(os.path.join(os.path.dirname(path), "figures", f))]}


def latest_epoch(conn):
    """The last moment recorded in the database (actions, window activity, events): the frozen 'now' of --demo,
    so blocks and self-checks look as they did at the end of the recording."""
    best = 0.0
    for sql in ("SELECT MAX(at_epoch) FROM actions", "SELECT MAX(end_epoch) FROM ip_windows",
                "SELECT MAX(ts_epoch) FROM events"):
        v = conn.execute(sql).fetchone()[0]
        if v is not None and v > best:
            best = float(v)
    return best
