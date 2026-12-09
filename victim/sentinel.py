#!/usr/bin/env python3
"""
sentinel.py — the SentinelAI pipeline: log lines -> parser -> database -> detector -> incidents.

Offline replay of saved logs (deterministic, no VM needed):
    python3 victim/sentinel.py --replay victim/logs/ssh-bruteforce-01.log victim/logs/recon-01.log

Live, on the victim (the user must be in the adm group, or use sudo, to read the logs):
    python3 victim/sentinel.py --follow /var/log/auth.log --follow /var/log/nginx/access.log

Each new incident is stored, handed to the responder (rules decide clear-cut attacks, the AI
decides grey-zone ML anomalies by risk; blocks go through sentinel-nft), then explained by the
LLM triage, and printed as JSON.
Use --no-block to detect without touching the firewall.

With --sessions-dir (live --follow only), the operator model also watches the SSH session recordings
(session_follower.py): belief per command, response policy, block/review once per source-IP window, and a
self-check 30 s after each block.
    python3 victim/sentinel.py --follow /var/log/auth.log --sessions-dir /var/log/skynet-sessions
"""

import argparse
import json
import os
import queue
import sys
import threading
import time
import tomllib

import db
import ml
from detector import Detector
from envload import load_env
from events import SSH_LOGIN_OK
from ml_detector import MLDetector
from parser import parse_line, parse_line_counted
from responder import Responder
from selfcheck import SelfCheck
from session_follower import SessionFollower
from reconcile import reconcile
from triage import Triager
from tailer import Tailer

HERE = os.path.dirname(os.path.abspath(__file__))


def load_config(path=None):
    path = path or os.path.join(HERE, "config.toml")
    with open(path, "rb") as f:
        return tomllib.load(f)


def incident_dict(inc, incident_id=None):
    return {
        "id": incident_id, "kind": inc.kind, "src_ip": inc.src_ip, "severity": inc.severity,
        "count": inc.count, "first_ts": inc.first_ts.isoformat(), "last_ts": inc.last_ts.isoformat(),
        "attack_ids": list(inc.attack_ids), "summary": inc.summary,
        **({"ml_factors": list(inc.factors)} if inc.factors else {}),
    }


class Pipeline:
    def __init__(self, conn, detector, ml_detector=None, on_incident=None):
        self.conn = conn
        self.detector = detector
        self.ml_detector = ml_detector
        self.on_incident = on_incident or (lambda inc, incident_id, ml_score: None)
        self.events = 0
        self.incidents = []

    def feed_event(self, event):
        db.insert_event(self.conn, event)
        if event.event_type == SSH_LOGIN_OK and event.src_port is not None:
            db.insert_login(self.conn, event.ts.timestamp(), event.user, event.src_ip, event.src_port)
        self.events += 1
        ml_incidents, ml_score = (self.ml_detector.feed(event) if self.ml_detector else ([], None))
        for inc in list(self.detector.feed(event)) + ml_incidents:
            incident_id = db.insert_incident(self.conn, inc)
            if ml_score is not None:
                db.set_ml_score(self.conn, incident_id, ml_score)
            self.incidents.append(inc)
            self.on_incident(inc, incident_id, ml_score)

    def feed_line(self, line):
        event, times = parse_line_counted(line)
        for _ in range(times):            # a folded "message repeated N times" line is N guesses (bug 60)
            self.feed_event(event)


def backfill_logins(conn, path):
    """Store every sshd login already in an auth log (startup: sessions opened before a restart must still
    match their login). Returns the number of Accepted lines read; storing twice adds nothing."""
    n = 0
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                e = parse_line(line)
                if e is not None and e.event_type == SSH_LOGIN_OK and e.src_port is not None:
                    db.insert_login(conn, e.ts.timestamp(), e.user, e.src_ip, e.src_port)
                    n += 1
    except OSError:
        return 0
    return n


def announce(inc, incident_id):
    print(json.dumps(incident_dict(inc, incident_id)), flush=True)


class TriageWorker:
    """Runs the LLM triage on a background thread with its own database connection. The tail loop used to wait
    for it: with a 20 s timeout per backend and a three-step chain, one incident could stop the reading of
    every log for a minute, so a second attacker went unblocked meanwhile (audit 2026-12-09)."""

    def __init__(self, db_path, triager):
        self.db_path, self.triager = db_path, triager
        self.queue = queue.Queue()
        threading.Thread(target=self._run, daemon=True, name="triage").start()

    def submit(self, inc, incident_id, record):
        self.queue.put((inc, incident_id, record))

    def _run(self):
        conn = db.connect(self.db_path)
        while True:
            inc, incident_id, record = self.queue.get()
            try:
                triage = self.triager.triage(inc, record)
                if triage:
                    db.set_triage(conn, incident_id, triage)
                    print(json.dumps({"id": incident_id, "triage": triage}), flush=True)
            except Exception as e:      # noqa: BLE001  an explanation failing must not end the worker
                print(f"[sentinel] triage of incident {incident_id} failed: {type(e).__name__}: {e}",
                      file=sys.stderr, flush=True)
            finally:
                self.queue.task_done()


def make_handler(conn, responder, triager, worker=None):
    """Incident -> block decision -> LLM explanation. Blocking happens first so a slow LLM never delays it;
    with a worker the explanation is written later, off the log-reading loop."""
    def handle(inc, incident_id, ml_score=None):
        record = responder.respond(inc)
        db.insert_action(conn, incident_id, record, time.time())
        triage = None
        if worker:
            worker.submit(inc, incident_id, record)
        elif triager:
            triage = triager.triage(inc, record)
        if triage:
            db.set_triage(conn, incident_id, triage)
        out = incident_dict(inc, incident_id)
        out["response"] = {k: record[k] for k in ("decision", "decided_by", "ttl", "ok", "reason", "detail")}
        if ml_score is not None:
            out["ml_score"] = round(ml_score, 3)
        if triage:
            out["triage"] = triage
        print(json.dumps(out), flush=True)
    return handle


def replay(paths, pipeline):
    events = []
    for path in paths:
        tailer = Tailer(path, from_start=True)
        try:
            events += [e for e, n in map(parse_line_counted, tailer.read_available()) for _ in range(n)]
        finally:
            tailer.close()
    for event in sorted(events, key=lambda e: e.ts):   # merge files in time order
        pipeline.feed_event(event)


def follow(paths, pipeline, poll=0.5, tick=None, tick_every=1.0, log=sys.stderr):
    """Tail the logs; call tick() (the session follower) at most every tick_every seconds.
    A log that does not exist yet (nginx not installed, auth.log mid-rotation at boot) is waited for and read from
    its start once it appears, instead of stopping the whole pipeline. An error in tick() is reported and the
    rules keep running: a bad recording must never switch off brute-force blocking (audit 2026-12-09)."""
    tailers, waiting = [], []
    for p in paths:
        try:
            tailers.append(Tailer(p, poll=poll))
        except FileNotFoundError:
            print(f"[sentinel] {p} does not exist yet; waiting for it", file=log, flush=True)
            waiting.append(p)
    next_tick = 0.0
    try:
        while True:
            busy = False
            for p in list(waiting):
                try:
                    tailers.append(Tailer(p, from_start=True, poll=poll))
                    waiting.remove(p)
                    print(f"[sentinel] {p} appeared; following it", file=log, flush=True)
                except FileNotFoundError:
                    pass
            for t in tailers:
                for line in t.read_available():
                    pipeline.feed_line(line)
                    busy = True
            if tick and time.monotonic() >= next_tick:
                try:
                    tick()
                except Exception as e:          # noqa: BLE001  the operator model must not take the rules down
                    print(f"[sentinel] session follower error (rules keep running): {type(e).__name__}: {e}",
                          file=log, flush=True)
                next_tick = time.monotonic() + tick_every
            if not busy:
                time.sleep(poll)
    finally:
        for t in tailers:
            t.close()


def make_session_tick(session_dir, conn, cfg, responder, auth_paths=()):
    """The operator-model follower as a callable for follow(), or None if its model is missing. The sshd
    logins already in auth_paths (the followed logs) are back-filled first: a recording is acted on only when
    it matches a login (Block 6, P3), and a restart must not forget the logins of sessions still open."""
    from bait import load_catalog
    from operator_model import OperatorModel
    from sentinel_nft import Refused, load_whitelist
    op_cfg = cfg.get("operator", {})
    path = op_cfg.get("model_path", "model/operator.json")
    path = path if os.path.isabs(path) else os.path.join(HERE, path)
    if not os.path.exists(path):
        print(f"[sentinel] operator model off (no {path}; train with operator_train.py)", file=sys.stderr)
        return None
    try:
        whitelist = {str(n) for n in load_whitelist()}
    except Refused as e:                 # the root helper refuses to block without it anyway
        print(f"[sentinel] {e}; operator model treats only loopback as protected", file=sys.stderr)
        whitelist = {"127.0.0.0/8"}
    try:
        model = OperatorModel.load(path)
    except (ValueError, OSError) as e:       # json.JSONDecodeError is a ValueError
        print(f"[sentinel] operator model off (cannot load {path}: {e})", file=sys.stderr)
        return None
    logins = sum(backfill_logins(conn, p) for p in auth_paths)
    if not logins:
        print("[sentinel] WARNING: no sshd logins in the followed logs (follow the auth log): every session "
              "recording stays unverified and is never acted on until its login is seen", file=sys.stderr)
    follower = SessionFollower(session_dir, conn, model, load_catalog(), op_cfg, responder,
                               SelfCheck(responder, conn), whitelist)
    print(f"[sentinel] operator model on: {session_dir} ({logins} sshd logins back-filled)", file=sys.stderr,
          flush=True)

    def tick():
        for window_id, d in follower.poll():
            print(json.dumps({"window": window_id, "action": d.action, "ttl": d.ttl,
                              "reasons": list(d.reasons)}), flush=True)
    return tick


def main(argv=None):
    ap = argparse.ArgumentParser(description="SentinelAI pipeline")
    ap.add_argument("--replay", nargs="+", metavar="FILE", help="process saved log files, then exit")
    ap.add_argument("--follow", action="append", metavar="FILE", help="watch a live log (repeatable)")
    ap.add_argument("--config", help="path to config.toml")
    ap.add_argument("--db", help="database path (overrides config)")
    ap.add_argument("--stdin", action="store_true", help="read log lines from standard input (live stream)")
    ap.add_argument("--no-block", action="store_true", help="detect and explain, never change the firewall")
    ap.add_argument("--no-llm", action="store_true", help="skip the LLM; use cached or template explanations")
    ap.add_argument("--no-ml", action="store_true", help="skip the ML anomaly scorer (rules-only system)")
    ap.add_argument("--no-ai-decisions", action="store_true",
                    help="ML still detects and explains, but never blocks (advisory mode)")
    ap.add_argument("--sessions-dir", metavar="DIR",
                    help="also run the operator model on SSH session recordings in DIR (with --follow)")
    args = ap.parse_args(argv)
    if sum(bool(x) for x in (args.replay, args.follow, args.stdin)) != 1:
        ap.error("give exactly one of --replay, --follow or --stdin")
    if args.sessions_dir and not args.follow:
        ap.error("--sessions-dir needs --follow (live mode)")

    load_env()
    cfg = load_config(args.config)
    conn = db.connect(args.db or cfg["paths"]["db"])
    resp_cfg = dict(cfg.get("response", {}))
    if args.no_ai_decisions:
        resp_cfg["ai_decisions"] = False
    if args.no_block or args.replay:          # replaying old logs must never block anyone
        resp_cfg["dry_run"] = True
    llm_cfg = dict(cfg.get("llm", {}))
    if args.no_llm:
        llm_cfg["enabled"] = False
    if llm_cfg.get("cache_path") and not os.path.isabs(llm_cfg["cache_path"]):
        llm_cfg["cache_path"] = os.path.join(HERE, llm_cfg["cache_path"])
    ml_detector = None
    if not args.no_ml:
        ml_cfg = dict(cfg.get("ml", {}))
        model_path = ml_cfg.pop("model_path", "model/sentinel_iforest.joblib")
        if not os.path.isabs(model_path):
            model_path = os.path.join(HERE, model_path)
        model = ml.load(model_path)
        if model is not None:
            ml_detector = MLDetector(model, ml_cfg)
            if model.block_prob is not None:
                resp_cfg.setdefault("ai_block_prob", model.block_prob)
        else:
            print(f"[sentinel] ML scorer off (no model/sklearn at {model_path})", file=sys.stderr)

    responder = Responder(resp_cfg)
    db_path = args.db or cfg["paths"]["db"]
    worker = TriageWorker(db_path, Triager(llm_cfg)) if not args.replay and db_path != ":memory:" else None
    handler = make_handler(conn, responder, Triager(llm_cfg), worker)
    pipeline = Pipeline(conn, Detector(cfg["detector"]), ml_detector=ml_detector, on_incident=handler)
    tick = make_session_tick(args.sessions_dir, conn, cfg, responder, args.follow) if args.sessions_dir else None

    try:
        if args.replay:
            replay(args.replay, pipeline)
            print(f"[sentinel] replayed {pipeline.events} events, {len(pipeline.incidents)} incidents",
                  file=sys.stderr)
        else:
            summary = reconcile(conn, responder, time.time())
            print(f"[sentinel] startup check: {json.dumps(summary)}", file=sys.stderr, flush=True)
            if args.stdin:
                print("[sentinel] reading log lines from stdin; Ctrl-C to stop", file=sys.stderr, flush=True)
                for line in sys.stdin:
                    pipeline.feed_line(line.rstrip("\n"))
            else:
                print(f"[sentinel] following {', '.join(args.follow)}; Ctrl-C to stop", file=sys.stderr)
                follow(args.follow, pipeline, tick=tick)
    except FileNotFoundError as e:
        sys.exit(f"[ERROR] log file not found: {e.filename}")
    except PermissionError as e:
        sys.exit(f"[ERROR] cannot read {e.filename} (add the user to the adm group or use sudo)")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
