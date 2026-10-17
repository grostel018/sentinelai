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
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))


def open_ro(path):
    # Read-only connection: the dashboard can never write to the pipeline's database.
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def state(conn, now):
    def rows(sql, *a):
        return [dict(r) for r in conn.execute(sql, a)]

    incidents = rows("SELECT id, kind, src_ip, severity, first_ts, last_ts, count, summary,"
                     " attack_ids, llm_summary FROM incidents ORDER BY last_epoch DESC, id DESC LIMIT 50")
    for i in incidents:
        i["attack_ids"] = json.loads(i["attack_ids"])
        i["triage"] = json.loads(i["llm_summary"]) if i["llm_summary"] else None
        del i["llm_summary"]

    actions = rows("SELECT ip, decision, ttl, ok, reason, at_epoch FROM actions"
                   " ORDER BY at_epoch DESC, id DESC LIMIT 50")
    # Active blocks: most recent block/restored/adopted per IP whose TTL has not elapsed.
    active = {}
    for a in sorted(actions, key=lambda x: x["at_epoch"]):
        if a["decision"] in ("block", "restored", "adopted") and a["ok"]:
            active[a["ip"]] = {"ip": a["ip"], "remaining": int(a["at_epoch"] + a["ttl"] - now)}
    blocked = sorted((b for b in active.values() if b["remaining"] > 0),
                     key=lambda b: -b["remaining"])

    events = rows("SELECT ts, source, event_type, src_ip, user, method, path, status"
                  " FROM events ORDER BY ts_epoch DESC, id DESC LIMIT 100")
    counts = {r["event_type"]: r["n"] for r in conn.execute(
        "SELECT event_type, COUNT(*) n FROM events GROUP BY event_type")}
    return {"now": now, "totals": {"events": conn.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                                   "incidents": len(incidents), "blocked": len(blocked),
                                   "by_type": counts},
            "incidents": incidents, "blocked": blocked, "events": events}


class Handler(BaseHTTPRequestHandler):
    db_path = None

    def _send(self, code, body, ctype):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?")[0] == "/api/state":
            try:
                conn = open_ro(self.db_path)
                try:
                    payload = json.dumps(state(conn, time.time()))
                finally:
                    conn.close()
                self._send(200, payload, "application/json")
            except sqlite3.Error as e:
                self._send(503, json.dumps({"error": str(e)}), "application/json")
        elif self.path == "/":
            self._send(200, PAGE, "text/html; charset=utf-8")
        else:
            self._send(404, "not found", "text/plain")

    def log_message(self, *a):
        pass


PAGE = """<!doctype html><html lang=en><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1">
<title>SentinelAI</title>
<style>
 :root{color-scheme:dark}
 body{margin:0;font:14px/1.5 system-ui,sans-serif;background:#0f1115;color:#e6e6e6}
 header{padding:12px 18px;background:#161a22;border-bottom:1px solid #2a2f3a;display:flex;
   gap:18px;align-items:center;flex-wrap:wrap}
 h1{font-size:16px;margin:0;color:#8ab4f8} .dot{color:#3fb950} .stale{color:#f85149}
 .cards{display:flex;gap:14px;flex-wrap:wrap} .card{background:#0f1115;border:1px solid #2a2f3a;
   border-radius:8px;padding:6px 12px} .card b{font-size:20px;display:block}
 main{padding:18px;display:grid;gap:18px;grid-template-columns:repeat(auto-fit,minmax(340px,1fr))}
 section{background:#161a22;border:1px solid #2a2f3a;border-radius:8px;overflow:hidden}
 h2{font-size:13px;margin:0;padding:8px 12px;background:#1c2230;text-transform:uppercase;letter-spacing:.04em}
 table{width:100%;border-collapse:collapse} td,th{padding:6px 10px;text-align:left;
   border-top:1px solid #222733;vertical-align:top} th{color:#9aa4b2;font-weight:600}
 .sev-critical{color:#f85149;font-weight:700}.sev-high{color:#ff8c42;font-weight:700}
 .sev-medium{color:#d6b24a}.sev-low{color:#9aa4b2}
 .pill{font-size:11px;padding:1px 6px;border-radius:10px;background:#22272e;color:#9aa4b2}
 .mono{font-family:ui-monospace,monospace} .rem{color:#3fb950;font-variant-numeric:tabular-nums}
 .src{font-size:11px;color:#6e7681} .empty{padding:14px;color:#6e7681}
</style>
<header>
 <h1>SentinelAI</h1>
 <span id=live class=dot>connecting…</span>
 <div class=cards>
  <div class=card><b id=c-events>–</b>events</div>
  <div class=card><b id=c-incidents>–</b>incidents</div>
  <div class=card><b id=c-blocked>–</b>blocked now</div>
 </div>
</header>
<main>
 <section><h2>Blocked IPs</h2><table id=blocked><tbody></tbody></table><div class=empty id=blocked-e>none</div></section>
 <section><h2>Incidents</h2><table id=incidents><tbody></tbody></table><div class=empty id=incidents-e>none yet</div></section>
 <section style=grid-column:1/-1><h2>Recent events</h2><table id=events><tbody></tbody></table></section>
</main>
<script>
const $=id=>document.getElementById(id);
function cell(text,cls){const td=document.createElement('td');td.textContent=text==null?'':String(text);if(cls)td.className=cls;return td}
function row(cells){const tr=document.createElement('tr');for(const c of cells)tr.appendChild(c);return tr}
function fill(id,rows){const t=$(id).querySelector('tbody');t.replaceChildren(...rows);const e=$(id+'-e');if(e)e.style.display=rows.length?'none':'block'}
function mmss(s){s=Math.max(0,s|0);return (s/60|0)+':'+String(s%60).padStart(2,'0')}
async function tick(){
 let s; try{const r=await fetch('/api/state');if(!r.ok)throw 0;s=await r.json()}catch(e){$('live').textContent='pipeline offline';$('live').className='stale';return}
 $('live').textContent='live';$('live').className='dot';
 $('c-events').textContent=s.totals.events;$('c-incidents').textContent=s.totals.incidents;$('c-blocked').textContent=s.totals.blocked;
 fill('blocked',s.blocked.map(b=>row([cell(b.ip,'mono'),cell(mmss(b.remaining),'rem')])));
 fill('incidents',s.incidents.map(i=>{
   const t=i.triage?i.triage.summary+'  ['+i.triage.source+']':'';
   return row([cell(i.kind.replace(/_/g,' '),'sev-'+i.severity),cell(i.src_ip,'mono'),
     cell(i.count),cell((i.attack_ids||[]).join(', '),'pill'),cell(t,'src')])}));
 fill('events',s.events.slice(0,60).map(e=>row([cell((e.ts||'').slice(11,19),'mono'),cell(e.source),
   cell(e.event_type),cell(e.src_ip,'mono'),cell(e.user||e.path||''),cell(e.status||'')])));
}
tick();setInterval(tick,2000);
</script>
</html>"""


def main(argv=None):
    ap = argparse.ArgumentParser(description="SentinelAI read-only dashboard")
    ap.add_argument("--db", default=os.path.join(HERE, "sentinel.db"))
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args(argv)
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
