#!/usr/bin/env python3
"""
sentinel.py — the SentinelAI pipeline: log lines -> parser -> database -> detector -> incidents.

Offline replay of saved logs (deterministic, no VM needed):
    python3 victim/sentinel.py --replay victim/logs/ssh-bruteforce-01.log victim/logs/recon-01.log

Live, on the victim (the user must be in the adm group, or use sudo, to read the logs):
    python3 victim/sentinel.py --follow /var/log/auth.log --follow /var/log/nginx/access.log

Each new incident is stored, handed to the responder (rule-based block decision, applied
through sentinel-nft), then explained by the advisory LLM triage, and printed as JSON.
Use --no-block to detect without touching the firewall.
"""

import argparse
import json
import os
import sys
import time
import tomllib

import db
from detector import Detector
from parser import parse_line
from responder import Responder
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
    }


class Pipeline:
    def __init__(self, conn, detector, on_incident=None):
        self.conn = conn
        self.detector = detector
        self.on_incident = on_incident or (lambda inc, incident_id: None)
        self.events = 0
        self.incidents = []

    def feed_event(self, event):
        db.insert_event(self.conn, event)
        self.events += 1
        for inc in self.detector.feed(event):
            incident_id = db.insert_incident(self.conn, inc)
            self.incidents.append(inc)
            self.on_incident(inc, incident_id)

    def feed_line(self, line):
        event = parse_line(line)
        if event is not None:
            self.feed_event(event)


def announce(inc, incident_id):
    print(json.dumps(incident_dict(inc, incident_id)), flush=True)


def make_handler(conn, responder, triager):
    """Incident -> block decision -> LLM explanation. Blocking happens first so a slow LLM never delays it."""
    def handle(inc, incident_id):
        record = responder.respond(inc)
        db.insert_action(conn, incident_id, record, time.time())
        triage = triager.triage(inc) if triager else None
        if triage:
            db.set_triage(conn, incident_id, triage)
        out = incident_dict(inc, incident_id)
        out["response"] = {k: record[k] for k in ("decision", "ttl", "ok", "reason", "detail")}
        if triage:
            out["triage"] = triage
        print(json.dumps(out), flush=True)
    return handle


def replay(paths, pipeline):
    events = []
    for path in paths:
        tailer = Tailer(path, from_start=True)
        try:
            events += [e for e in map(parse_line, tailer.read_available()) if e]
        finally:
            tailer.close()
    for event in sorted(events, key=lambda e: e.ts):   # merge files in time order
        pipeline.feed_event(event)


def follow(paths, pipeline, poll=0.5):
    tailers = [Tailer(p, poll=poll) for p in paths]
    try:
        while True:
            busy = False
            for t in tailers:
                for line in t.read_available():
                    pipeline.feed_line(line)
                    busy = True
            if not busy:
                time.sleep(poll)
    finally:
        for t in tailers:
            t.close()


def main(argv=None):
    ap = argparse.ArgumentParser(description="SentinelAI pipeline")
    ap.add_argument("--replay", nargs="+", metavar="FILE", help="process saved log files, then exit")
    ap.add_argument("--follow", action="append", metavar="FILE", help="watch a live log (repeatable)")
    ap.add_argument("--config", help="path to config.toml")
    ap.add_argument("--db", help="database path (overrides config)")
    ap.add_argument("--no-block", action="store_true", help="detect and explain, never change the firewall")
    ap.add_argument("--no-llm", action="store_true", help="skip the LLM; use cached or template explanations")
    args = ap.parse_args(argv)
    if bool(args.replay) == bool(args.follow):
        ap.error("give exactly one of --replay or --follow")

    cfg = load_config(args.config)
    conn = db.connect(args.db or cfg["paths"]["db"])
    resp_cfg = dict(cfg.get("response", {}))
    if args.no_block or args.replay:          # replaying old logs must never block anyone
        resp_cfg["dry_run"] = True
    llm_cfg = dict(cfg.get("llm", {}))
    if args.no_llm:
        llm_cfg["enabled"] = False
    if llm_cfg.get("cache_path") and not os.path.isabs(llm_cfg["cache_path"]):
        llm_cfg["cache_path"] = os.path.join(HERE, llm_cfg["cache_path"])
    responder = Responder(resp_cfg)
    handler = make_handler(conn, responder, Triager(llm_cfg))
    pipeline = Pipeline(conn, Detector(cfg["detector"]), on_incident=handler)

    try:
        if args.replay:
            replay(args.replay, pipeline)
            print(f"[sentinel] replayed {pipeline.events} events, {len(pipeline.incidents)} incidents",
                  file=sys.stderr)
        else:
            print(f"[sentinel] following {', '.join(args.follow)}; Ctrl-C to stop", file=sys.stderr)
            summary = reconcile(conn, responder, time.time())
            print(f"[sentinel] startup check: {json.dumps(summary)}", file=sys.stderr, flush=True)
            follow(args.follow, pipeline)
    except FileNotFoundError as e:
        sys.exit(f"[ERROR] log file not found: {e.filename}")
    except PermissionError as e:
        sys.exit(f"[ERROR] cannot read {e.filename} (add the user to the adm group or use sudo)")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
