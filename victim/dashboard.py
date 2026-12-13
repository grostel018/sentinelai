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
import pathlib
import re
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import assistant as assistant_mod
import dashboard_api

HERE = os.path.dirname(os.path.abspath(__file__))


MAX_BODY = 16 * 1024      # /api/ask: a question is capped at 500 characters anyway


def ro_uri(path):
    """file: URI for a read-only open. The path is percent-encoded: a raw '?', '#' or '%' in it used to open a
    different file or fail (audit 2026-12-09)."""
    return pathlib.Path(os.path.abspath(path)).as_uri() + "?mode=ro"


def open_ro(path):
    # Read-only connection: the dashboard can never write to the pipeline's database.
    conn = sqlite3.connect(ro_uri(path), uri=True, check_same_thread=False)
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

    # Active blocks: most recent real block/restored/adopted per IP whose TTL has not elapsed. Queried on their own
    # (they used to be picked from the newest 50 actions only, so a burst of reviews hid a live block) and without
    # dry runs, which never touched the firewall (audit 2026-12-09).
    cols_a = {r[1] for r in conn.execute("PRAGMA table_info(actions)")}
    win_col = "window_id" if "window_id" in cols_a else "NULL AS window_id"
    active = {}
    for a in rows(f"SELECT ip, ttl, reason, at_epoch, {win_col} FROM actions WHERE ok = 1 AND decision IN"
                  " ('block', 'restored', 'adopted') AND at_epoch + ttl > ? AND COALESCE(detail, '') NOT LIKE"
                  " 'dry run%' ORDER BY at_epoch, id", now):
        active[a["ip"]] = {"ip": a["ip"], "remaining": int(a["at_epoch"] + a["ttl"] - now), "ttl": a["ttl"],
                           "reason": a["reason"], "by_model": a["window_id"] is not None or
                           (a["reason"] or "").startswith("AI:")}
    blocked = sorted((b for b in active.values() if b["remaining"] > 0),
                     key=lambda b: -b["remaining"])

    events = rows("SELECT ts, source, event_type, src_ip, user, method, path, status"
                  " FROM events ORDER BY ts_epoch DESC, id DESC LIMIT 100")
    counts = {r["event_type"]: r["n"] for r in conn.execute(
        "SELECT event_type, COUNT(*) n FROM events GROUP BY event_type")}
    ai_blocked = sum(b.pop("by_model") for b in blocked)    # ML (AI:) and operator-model blocks
    return {"now": now, "totals": {"events": conn.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                                   # the table total, not len(incidents): that list is capped at 50 rows
                                   "incidents": conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0],
                                   "blocked": len(blocked), "ai_blocked": ai_blocked,
                                   "by_type": counts},
            "incidents": incidents, "blocked": blocked, "events": events}


class Handler(BaseHTTPRequestHandler):
    db_path = None
    llm_config = {}
    replay = False                       # --demo: the page shows "Replaying a recording" (not guessed from clocks)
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
        except (ValueError, TypeError):
            return self._send(400, json.dumps({"error": "bad request"}), "application/json")
        # a negative length used to read until the client hung up, a huge one to read it all (audit 2026-12-09)
        if not 0 <= length <= MAX_BODY:
            self._send(413, json.dumps({"error": "request too large"}), "application/json")
            return self._discard(length)
        # read the body before any refusal: closing with unread data resets the connection on Windows and the
        # client loses the error reply (2026-12-13)
        raw = self.rfile.read(length)
        # JSON only: a browser sends text/plain or form posts cross-site without a CORS preflight, so any page
        # open in the same browser could spend the LLM key; a JSON post needs a preflight we never answer (bug 59)
        if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
            return self._send(415, json.dumps({"error": "send the question as application/json"}),
                              "application/json")
        try:
            body = json.loads(raw or b"{}")
            question = body.get("question", "") if isinstance(body, dict) else None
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
        except Exception as e:             # noqa: BLE001  always answer: the page waits for a reply
            self._send(500, json.dumps({"error": f"assistant failed: {type(e).__name__}"}), "application/json")

    def _discard(self, length, limit=1 << 20, wait=0.5):
        """Throw away what an over-long request already sent (at most limit bytes, never waiting longer than wait
        for more), so closing the connection does not reset it before the client has read the 413."""
        left = min(max(length, 0), limit)
        try:
            self.wfile.flush()
            self.connection.settimeout(wait)
            while left > 0:
                got = self.rfile.read1(min(left, 65536))
                if not got:
                    break
                left -= len(got)
        except OSError:
            pass
        self.close_connection = True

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
            return self._json(lambda c: dict(state(c, type(self).now_fn()), replay=type(self).replay))
        if path == "/api/sessions":
            return self._json(dashboard_api.sessions_list)
        if path == "/api/attackers":
            return self._json(dashboard_api.attackers)
        if path == "/api/decisions":
            return self._json(dashboard_api.decisions)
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
            except (ValueError, KeyError, TypeError) as e:     # half-written or older-format results file
                return self._send(503, json.dumps({"error": f"results file unreadable ({type(e).__name__}): "
                                                            f"{RESULTS_MISSING}"}), "application/json")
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


DEMO_DB = os.path.join(HERE, "demo", "skynet-demo.db")
DEMO_LLM = os.path.join(HERE, "demo", "llm.toml")


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description="Skynet read-only dashboard")
    ap.add_argument("--db", default=os.path.join(HERE, "sentinel.db"))
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--config", help="config.toml to read the [llm] section from (for the assistant)")
    ap.add_argument("--demo", action="store_true",
                    help="replay the committed demo database (no VMs, no install); clock frozen at its end")
    args = ap.parse_args(argv)
    if args.demo:
        args.db = DEMO_DB if args.db == ap.get_default("db") else args.db
        args.config = args.config or DEMO_LLM
    return args


def build_handler_config(args, load_env=True):
    """Set the Handler's database, LLM config and clock from parsed arguments."""
    if load_env:
        try:
            from envload import load_env as _load
            _load()
        except Exception:
            pass
    cfg = {}
    if args.config:
        import tomllib
        with open(args.config, "rb") as f:
            cfg = tomllib.load(f).get("llm", {})
    if os.environ.get("SKYNET_OLLAMA_HOST"):
        cfg["ollama_host"] = os.environ["SKYNET_OLLAMA_HOST"]   # the desktop's Tailscale address, kept out of git
    Handler.llm_config = cfg
    Handler.db_path = args.db
    if args.demo:
        conn = open_ro(args.db)
        try:
            frozen = dashboard_api.latest_epoch(conn)
        finally:
            conn.close()
        Handler.now_fn = staticmethod(lambda: frozen)
    else:
        Handler.now_fn = staticmethod(time.time)
    Handler.replay = bool(args.demo)


def main(argv=None):
    args = parse_args(argv)
    build_handler_config(args)
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    label = "Skynet demo" if args.demo else "Skynet"
    print(f"{label}: http://{args.host}:{srv.server_port}/  (db {args.db}); Ctrl-C to stop")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
