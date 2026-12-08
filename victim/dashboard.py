#!/usr/bin/env python3
"""
dashboard.py — read-only web view of SentinelAI, using only the Python standard library
(no install needed; safe on a slow laptop). Run it alongside the live pipeline:

    python3 victim/dashboard.py --db ~/sentinel.db [--port 8787]

Then open http://127.0.0.1:8787/ . The page polls /api/state every 2 s.

Read-only by design: it opens the database read-only and serves GET only. It never blocks,
unblocks or changes anything, so a viewer (or a bug in the page) cannot touch the firewall.
Attacker-controlled text (usernames, paths) is escaped in the browser via textContent.
"""

import argparse
import json
import os
import re
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import assistant as assistant_mod
import dashboard_api

HERE = os.path.dirname(os.path.abspath(__file__))


def open_ro(path):
    # Read-only connection: the dashboard can never write to the pipeline's database.
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def state(conn, now):
    def rows(sql, *a):
        return [dict(r) for r in conn.execute(sql, a)]

    cols = {r[1] for r in conn.execute("PRAGMA table_info(incidents)")}
    factors_col = "ml_factors" if "ml_factors" in cols else "NULL AS ml_factors"   # pre-AI databases
    incidents = rows("SELECT i.id, kind, src_ip, severity, first_ts, last_ts, count, summary, attack_ids,"
                     f" ml_score, llm_summary, {factors_col}, a.decision, a.ttl AS decision_ttl,"
                     " a.reason AS decision_reason FROM incidents i LEFT JOIN actions a ON a.id ="
                     " (SELECT MAX(id) FROM actions WHERE incident_id = i.id)"
                     " ORDER BY last_epoch DESC, i.id DESC LIMIT 50")
    for i in incidents:
        i["attack_ids"] = json.loads(i["attack_ids"])
        i["triage"] = json.loads(i["llm_summary"]) if i["llm_summary"] else None
        i["ml_factors"] = json.loads(i["ml_factors"]) if i["ml_factors"] else []
        i["decided_by"] = "ai" if (i["decision_reason"] or "").startswith("AI:") else "rules"
        del i["llm_summary"]

    actions = rows("SELECT ip, decision, ttl, ok, reason, at_epoch FROM actions"
                   " ORDER BY at_epoch DESC, id DESC LIMIT 50")
    # Active blocks: most recent block/restored/adopted per IP whose TTL has not elapsed.
    active = {}
    for a in sorted(actions, key=lambda x: x["at_epoch"]):
        if a["decision"] in ("block", "restored", "adopted") and a["ok"]:
            active[a["ip"]] = {"ip": a["ip"], "remaining": int(a["at_epoch"] + a["ttl"] - now),
                               "ttl": a["ttl"], "reason": a["reason"]}
    blocked = sorted((b for b in active.values() if b["remaining"] > 0),
                     key=lambda b: -b["remaining"])

    events = rows("SELECT ts, source, event_type, src_ip, user, method, path, status"
                  " FROM events ORDER BY ts_epoch DESC, id DESC LIMIT 100")
    counts = {r["event_type"]: r["n"] for r in conn.execute(
        "SELECT event_type, COUNT(*) n FROM events GROUP BY event_type")}
    ai_blocked = sum(b["reason"].startswith("AI:") for b in blocked)
    return {"now": now, "totals": {"events": conn.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                                   "incidents": len(incidents), "blocked": len(blocked), "ai_blocked": ai_blocked,
                                   "by_type": counts},
            "incidents": incidents, "blocked": blocked, "events": events}


class Handler(BaseHTTPRequestHandler):
    db_path = None
    llm_config = {}
    repo_root = os.path.dirname(HERE)   # docs/operator-results.json and docs/figures live here
    now_fn = staticmethod(time.time)   # --demo freezes it at the end of the recording

    def _send(self, code, body, ctype):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path.split("?")[0] != "/api/ask":
            return self._send(404, "not found", "text/plain")
        try:
            length = int(self.headers.get("Content-Length", 0))
            question = json.loads(self.rfile.read(length) or b"{}").get("question", "")
        except (ValueError, TypeError):
            return self._send(400, json.dumps({"error": "bad request"}), "application/json")
        if not isinstance(question, str) or not question.strip():
            return self._send(400, json.dumps({"error": "empty question"}), "application/json")
        try:
            conn = open_ro(self.db_path)   # read-only: the assistant can never change anything
            try:
                result = assistant_mod.Assistant(conn, llm_config=self.llm_config).ask(question[:500])
            finally:
                conn.close()
            self._send(200, json.dumps(result), "application/json")
        except sqlite3.Error as e:
            self._send(503, json.dumps({"error": str(e)}), "application/json")

    def _json(self, fn, missing="not found"):
        """Run fn(conn) on a fresh read-only connection and send its result as JSON (503 if the DB is unusable)."""
        try:
            conn = open_ro(self.db_path)
            try:
                payload = fn(conn)
            finally:
                conn.close()
        except sqlite3.Error as e:
            return self._send(503, json.dumps({"error": str(e)}), "application/json")
        if payload is None:
            return self._send(404, json.dumps({"error": missing}), "application/json")
        self._send(200, json.dumps(payload), "application/json")

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/api/state":
            return self._json(lambda c: state(c, type(self).now_fn()))
        if path == "/api/sessions":
            return self._json(dashboard_api.sessions_list)
        if path.startswith("/api/session/"):
            raw = path[len("/api/session/"):]
            if not raw.isdigit() or int(raw) < 1:
                return self._send(400, json.dumps({"error": "session number must be a positive integer"}),
                                  "application/json")
            n = int(raw)
            return self._json(lambda c: dashboard_api.session_detail(c, n), missing=f"no session {n}")
        if path == "/api/results":
            try:
                summary = dashboard_api.results_summary(
                    os.path.join(type(self).repo_root, "docs", "operator-results.json"))
            except FileNotFoundError:
                return self._send(503, json.dumps({"error": RESULTS_MISSING}), "application/json")
            return self._send(200, json.dumps(summary), "application/json")
        if path.startswith("/figures/"):
            name = path[len("/figures/"):]
            fig = os.path.join(type(self).repo_root, "docs", "figures", name)
            if not FIGURE_NAME.fullmatch(name) or not os.path.isfile(fig):
                return self._send(404, "not found", "text/plain")
            with open(fig, "rb") as f:
                return self._send(200, f.read(), "image/png")
        if path == "/":
            return self._send(200, PAGE, "text/html; charset=utf-8")
        self._send(404, "not found", "text/plain")

    def log_message(self, *a):
        pass


RESULTS_MISSING = "results not generated: run python victim/operator_train.py"
FIGURE_NAME = re.compile(r"[a-z0-9_]+\.png")


def _load_page():
    with open(os.path.join(HERE, "dashboard_page.html"), encoding="utf-8") as f:
        return f.read()


PAGE = _load_page()


def main(argv=None):
    ap = argparse.ArgumentParser(description="SentinelAI read-only dashboard")
    ap.add_argument("--db", default=os.path.join(HERE, "sentinel.db"))
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--config", help="config.toml to read the [llm] section from (for the assistant)")
    args = ap.parse_args(argv)
    try:
        from envload import load_env
        load_env()
    except Exception:
        pass
    if args.config:
        import tomllib
        with open(args.config, "rb") as f:
            Handler.llm_config = tomllib.load(f).get("llm", {})
    Handler.db_path = args.db
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"[dashboard] http://{args.host}:{args.port}/  (db {args.db}); Ctrl-C to stop")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
