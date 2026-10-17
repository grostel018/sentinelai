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

import assistant as assistant_mod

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
                     " attack_ids, ml_score, llm_summary FROM incidents ORDER BY last_epoch DESC, id DESC LIMIT 50")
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
    llm_config = {}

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
 <section><h2>Incidents</h2><table id=incidents><thead><tr><th>kind</th><th>source IP</th><th>count</th><th>ML risk</th><th>ATT&CK</th><th>AI explanation</th></tr></thead><tbody></tbody></table><div class=empty id=incidents-e>none yet</div></section>
 <section style=grid-column:1/-1><h2>Recent events</h2><table id=events><tbody></tbody></table></section>
 <section style=grid-column:1/-1>
   <h2>Ask the AI assistant</h2>
   <div id=chat style="padding:10px;max-height:240px;overflow:auto"></div>
   <div style="display:flex;gap:8px;padding:10px;border-top:1px solid #222733">
     <input id=q placeholder="e.g. why was 192.168.56.20 blocked?  ·  who is the top attacker?"
            style="flex:1;padding:8px;background:#0f1115;color:#e6e6e6;border:1px solid #2a2f3a;border-radius:6px">
     <button id=send style="padding:8px 16px;background:#1f6feb;color:#fff;border:0;border-radius:6px;cursor:pointer">Ask</button>
   </div>
 </section>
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
   const ml=(i.ml_score==null)?'':Number(i.ml_score).toFixed(2);
   return row([cell(i.kind.replace(/_/g,' '),'sev-'+i.severity),cell(i.src_ip,'mono'),
     cell(i.count),cell(ml,'rem'),cell((i.attack_ids||[]).join(', '),'pill'),cell(t,'src')])}));
 fill('events',s.events.slice(0,60).map(e=>row([cell((e.ts||'').slice(11,19),'mono'),cell(e.source),
   cell(e.event_type),cell(e.src_ip,'mono'),cell(e.user||e.path||''),cell(e.status||'')])));
}
tick();setInterval(tick,2000);

const chat=$('chat'),qbox=$('q'),send=$('send');
function bubble(who,text,cls){const d=document.createElement('div');d.style.margin='6px 0';
  const b=document.createElement('span');b.textContent=who+': ';b.style.color='#8ab4f8';b.style.fontWeight='600';
  const t=document.createElement('span');t.textContent=text;if(cls)t.className=cls;
  d.appendChild(b);d.appendChild(t);chat.appendChild(d);chat.scrollTop=chat.scrollHeight;return t}
async function ask(){
  const q=qbox.value.trim();if(!q)return;qbox.value='';bubble('You',q);
  const pending=bubble('AI','thinking…','src');send.disabled=true;
  try{const r=await fetch('/api/ask',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({question:q})});
    const d=await r.json();pending.textContent=d.answer||d.error||'(no answer)';pending.className='';
    if(d.source)bubble('',' ['+d.source+']','src');
  }catch(e){pending.textContent='assistant offline';pending.className='stale'}
  send.disabled=false;qbox.focus();
}
send.onclick=ask;qbox.addEventListener('keydown',e=>{if(e.key==='Enter')ask()});
</script>
</html>"""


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
