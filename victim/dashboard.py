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
            active[a["ip"]] = {"ip": a["ip"], "remaining": int(a["at_epoch"] + a["ttl"] - now),
                               "ttl": a["ttl"], "reason": a["reason"]}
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
 :root{
   --bg:#0a0d13; --surface:#11151e; --surface-2:#161b26; --raised:#1b212e;
   --border:rgba(255,255,255,.07); --border-2:rgba(255,255,255,.12);
   --ink:#e9eef5; --ink-2:#9aa6b6; --ink-3:#616b7b;
   --brand:#38bdf8; --brand-dim:#0ea5e9;
   --crit:#ff5c6c; --crit-bg:rgba(255,92,108,.13);
   --high:#ff9f43; --high-bg:rgba(255,159,67,.13);
   --med:#f4c044; --med-bg:rgba(244,192,68,.13);
   --low:#5b9bff; --low-bg:rgba(91,155,255,.13);
   --ok:#3ecf8e; --ok-bg:rgba(62,207,142,.13);
   --mono:ui-monospace,"SF Mono","JetBrains Mono",Menlo,Consolas,monospace;
   color-scheme:dark;
 }
 *{box-sizing:border-box}
 body{margin:0;background:
   radial-gradient(1200px 600px at 80% -10%,rgba(56,189,248,.06),transparent 60%),var(--bg);
   color:var(--ink);font:14px/1.55 -apple-system,"Segoe UI",Roboto,Inter,system-ui,sans-serif;
   -webkit-font-smoothing:antialiased}
 a{color:inherit}
 .wrap{max-width:1280px;margin:0 auto;padding:0 20px 40px}

 /* header */
 header{position:sticky;top:0;z-index:10;backdrop-filter:blur(12px);
   background:linear-gradient(180deg,rgba(10,13,19,.92),rgba(10,13,19,.75));
   border-bottom:1px solid var(--border)}
 .bar{max-width:1280px;margin:0 auto;padding:14px 20px;display:flex;align-items:center;gap:14px}
 .logo{width:34px;height:34px;flex:0 0 auto;filter:drop-shadow(0 0 10px rgba(56,189,248,.35))}
 .brand{font-size:17px;font-weight:700;letter-spacing:-.01em}
 .brand span{color:var(--brand)}
 .tag{font-size:12px;color:var(--ink-3);margin-top:-2px}
 .spacer{flex:1}
 .live{display:flex;align-items:center;gap:7px;font-size:12px;font-weight:600;color:var(--ok);
   background:var(--ok-bg);border:1px solid rgba(62,207,142,.25);padding:5px 11px;border-radius:20px}
 .live.stale{color:var(--crit);background:var(--crit-bg);border-color:rgba(255,92,108,.3)}
 .pulse{width:8px;height:8px;border-radius:50%;background:currentColor;box-shadow:0 0 0 0 currentColor;
   animation:pulse 1.8s infinite}
 @keyframes pulse{0%{box-shadow:0 0 0 0 rgba(62,207,142,.5)}70%{box-shadow:0 0 0 7px rgba(62,207,142,0)}100%{box-shadow:0 0 0 0 rgba(62,207,142,0)}}
 .updated{font-size:12px;color:var(--ink-3);font-variant-numeric:tabular-nums}

 /* stat tiles */
 .stats{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:22px 0}
 .tile{background:linear-gradient(180deg,var(--surface-2),var(--surface));border:1px solid var(--border);
   border-radius:14px;padding:16px 18px;position:relative;overflow:hidden}
 .tile .k{font-size:12px;color:var(--ink-2);font-weight:600;text-transform:uppercase;letter-spacing:.06em;
   display:flex;align-items:center;gap:7px}
 .tile .v{font-size:30px;font-weight:750;margin-top:8px;letter-spacing:-.02em;font-variant-numeric:tabular-nums}
 .tile .sub{font-size:12px;color:var(--ink-3);margin-top:2px}
 .tile .ic{width:16px;height:16px;opacity:.8}
 .tile.accent-b{box-shadow:inset 0 0 0 1px rgba(56,189,248,.18)}
 .tile .v.danger{color:var(--crit)} .tile .v.ok{color:var(--ok)}
 .threat{margin-left:auto;font-size:11px;font-weight:700;padding:3px 9px;border-radius:20px}

 /* layout */
 .grid{display:grid;grid-template-columns:1.9fr 1fr;gap:16px}
 @media(max-width:900px){.grid{grid-template-columns:1fr}.stats{grid-template-columns:repeat(2,1fr)}}
 section.card{background:var(--surface);border:1px solid var(--border);border-radius:14px;overflow:hidden}
 .card>h2{font-size:12px;margin:0;padding:13px 16px;letter-spacing:.07em;text-transform:uppercase;
   color:var(--ink-2);font-weight:700;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:8px}
 .card>h2 .count{margin-left:auto;color:var(--ink-3);font-weight:600;font-size:11px}
 .empty{padding:22px 16px;color:var(--ink-3);text-align:center;font-size:13px}

 /* incidents */
 .inc{display:grid;grid-template-columns:4px 1fr;border-bottom:1px solid var(--border)}
 .inc:last-child{border-bottom:0}
 .inc .accent{background:var(--ink-3)}
 .inc.sev-critical .accent{background:var(--crit)} .inc.sev-high .accent{background:var(--high)}
 .inc.sev-medium .accent{background:var(--med)} .inc.sev-low .accent{background:var(--low)}
 .inc .body{padding:13px 16px;display:flex;flex-direction:column;gap:9px}
 .inc .top{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
 .badge{font-size:11px;font-weight:700;padding:3px 9px;border-radius:7px;letter-spacing:.02em;
   display:inline-flex;align-items:center;gap:6px}
 .badge::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
 .sev-critical .badge,.b-critical{color:var(--crit);background:var(--crit-bg)}
 .sev-high .badge,.b-high{color:var(--high);background:var(--high-bg)}
 .sev-medium .badge,.b-medium{color:var(--med);background:var(--med-bg)}
 .sev-low .badge,.b-low{color:var(--low);background:var(--low-bg)}
 .ip{font-family:var(--mono);font-size:13px;color:var(--ink)}
 .chip{font-size:11px;color:var(--ink-2);background:var(--raised);border:1px solid var(--border-2);
   padding:2px 8px;border-radius:6px;font-family:var(--mono)}
 .muted{color:var(--ink-3);font-size:12px;margin-left:auto}
 .explain{font-size:13px;color:var(--ink-2);line-height:1.5}
 .src{font-size:10px;text-transform:uppercase;letter-spacing:.05em;color:var(--ink-3);
   border:1px solid var(--border-2);padding:1px 6px;border-radius:5px;margin-left:6px;vertical-align:1px}
 /* ML risk meter */
 .meter{display:flex;align-items:center;gap:9px;min-width:150px}
 .meter .track{flex:1;height:6px;border-radius:4px;background:var(--raised);overflow:hidden}
 .meter .fill{height:100%;border-radius:4px;transition:width .4s}
 .meter .val{font-family:var(--mono);font-size:12px;font-weight:600;width:34px;text-align:right}
 .meter .lbl{font-size:11px;color:var(--ink-3);text-transform:uppercase;letter-spacing:.04em}

 /* blocked */
 .blk{padding:13px 16px;border-bottom:1px solid var(--border)}
 .blk:last-child{border-bottom:0}
 .blk .row{display:flex;align-items:center;gap:8px}
 .blk .cd{margin-left:auto;font-family:var(--mono);font-weight:700;color:var(--crit);font-variant-numeric:tabular-nums}
 .blk .track{height:5px;border-radius:3px;background:var(--raised);margin-top:9px;overflow:hidden}
 .blk .bar{height:100%;background:linear-gradient(90deg,var(--crit),var(--high));transition:width 1s linear}
 .blk .why{font-size:11px;color:var(--ink-3);margin-top:6px}
 .shield{width:14px;height:14px;color:var(--crit)}

 /* events */
 .evts{max-height:300px;overflow:auto}
 .evt{display:flex;align-items:center;gap:12px;padding:7px 16px;font-size:13px;border-bottom:1px solid rgba(255,255,255,.03)}
 .evt .t{font-family:var(--mono);color:var(--ink-3);font-size:12px;width:62px;flex:0 0 auto}
 .evt .dot{width:7px;height:7px;border-radius:50%;flex:0 0 auto;background:var(--ink-3)}
 .evt.e-fail .dot{background:var(--high)} .evt.e-invalid .dot{background:var(--crit)}
 .evt.e-ok .dot{background:var(--ok)} .evt.e-http .dot{background:var(--low)}
 .evt .ty{width:130px;flex:0 0 auto;color:var(--ink-2)}
 .evt .ip{flex:0 0 auto;width:120px}
 .evt .x{color:var(--ink-3);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}

 /* assistant */
 .ai{margin-top:16px}
 .chat{padding:14px 16px;max-height:300px;overflow:auto;display:flex;flex-direction:column;gap:12px}
 .msg{max-width:82%;padding:10px 13px;border-radius:12px;font-size:13px;line-height:1.5}
 .msg.you{align-self:flex-end;background:var(--brand-dim);color:#06131c;font-weight:500;border-bottom-right-radius:4px}
 .msg.ai{align-self:flex-start;background:var(--raised);border:1px solid var(--border);border-bottom-left-radius:4px}
 .msg.ai .who{font-size:11px;font-weight:700;color:var(--brand);margin-bottom:3px;display:flex;align-items:center;gap:5px}
 .msg.ai.err{color:var(--crit)}
 .ask{display:flex;gap:10px;padding:14px 16px;border-top:1px solid var(--border)}
 .ask input{flex:1;padding:11px 14px;background:var(--bg);color:var(--ink);border:1px solid var(--border-2);
   border-radius:10px;font:inherit;outline:none}
 .ask input:focus{border-color:var(--brand);box-shadow:0 0 0 3px rgba(56,189,248,.12)}
 .ask button{padding:0 20px;background:var(--brand);color:#06131c;border:0;border-radius:10px;
   font-weight:700;cursor:pointer;font-size:13px}
 .ask button:hover{background:#7dd3fc} .ask button:disabled{opacity:.5;cursor:default}
 .chips{display:flex;gap:8px;flex-wrap:wrap;padding:0 16px 14px}
 .qchip{font-size:12px;color:var(--ink-2);background:var(--raised);border:1px solid var(--border-2);
   padding:6px 11px;border-radius:18px;cursor:pointer}
 .qchip:hover{border-color:var(--brand);color:var(--ink)}
 ::-webkit-scrollbar{width:9px;height:9px}::-webkit-scrollbar-thumb{background:var(--border-2);border-radius:5px}
</style>
<header><div class=bar>
 <svg class=logo viewBox="0 0 24 24" fill=none><path d="M12 2L4 5v6c0 5 3.4 8.5 8 11 4.6-2.5 8-6 8-11V5l-8-3z"
   fill="rgba(56,189,248,.14)" stroke="#38bdf8" stroke-width="1.4"/><path d="M8.5 12l2.3 2.3L15.5 9.5"
   stroke="#38bdf8" stroke-width="1.6" stroke-linecap=round stroke-linejoin=round/></svg>
 <div><div class=brand>Sentinel<span>AI</span></div><div class=tag>Autonomous Intrusion Detection &amp; Response</div></div>
 <div class=spacer></div>
 <span id=live class=live><span class=pulse></span><span id=livetxt>connecting</span></span>
 <span class=updated id=updated></span>
</div></header>

<div class=wrap>
 <div class=stats>
  <div class="tile accent-b"><div class=k><svg class=ic viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2><path d="M3 12h4l3 8 4-16 3 8h4"/></svg>Events monitored</div><div class=v id=c-events>0</div><div class=sub id=c-rate>live log stream</div></div>
  <div class=tile><div class=k><svg class=ic viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2><path d="M12 9v4m0 4h.01M10.3 3.9L2 18a2 2 0 001.7 3h16.6a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z"/></svg>Incidents</div><div class=v id=c-incidents>0</div><div class=sub>detected by rules + AI</div></div>
  <div class=tile><div class=k><svg class=ic viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2><rect x=5 y=11 width=14 height=10 rx=2/><path d="M8 11V7a4 4 0 018 0v4"/></svg>IPs blocked</div><div class="v" id=c-blocked>0</div><div class=sub>auto-expiring</div></div>
  <div class=tile><div class=k><svg class=ic viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2><circle cx=12 cy=12 r=9/><path d="M12 7v5l3 2"/></svg>Threat level<span class=threat id=threat>—</span></div><div class=v id=c-worst style=font-size:19px;margin-top:12px>Nominal</div><div class=sub id=c-worst-sub>no active threats</div></div>
 </div>

 <div class=grid>
  <section class=card><h2>Incidents<span class=count id=inc-count></span></h2><div id=incidents></div><div class=empty id=incidents-e>No incidents yet — the system is watching.</div></section>
  <section class=card><h2><svg class=shield viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2><rect x=5 y=11 width=14 height=10 rx=2/><path d="M8 11V7a4 4 0 018 0v4"/></svg>Blocked IPs<span class=count id=blk-count></span></h2><div id=blocked></div><div class=empty id=blocked-e>None blocked.</div></section>
 </div>

 <section class="card" style=margin-top:16px><h2>Live event stream<span class=count id=evt-count></span></h2><div class=evts id=events></div></section>

 <section class="card ai"><h2><svg class=ic viewBox="0 0 24 24" fill=none stroke=var(--brand) stroke-width=2 style=width:15px;height:15px><path d="M12 2a9 9 0 00-9 9c0 2 .7 3.8 1.8 5.2L4 22l5-1.6A9 9 0 1012 2z"/></svg>AI security assistant</h2>
  <div class=chat id=chat></div>
  <div class=chips>
   <span class=qchip onclick="sendQ('Who is the most active attacker?')">Who is the most active attacker?</span>
   <span class=qchip onclick="sendQ('How many attacks so far?')">How many attacks?</span>
   <span class=qchip onclick="sendQ('What is currently blocked?')">What's blocked?</span>
  </div>
  <div class=ask><input id=q placeholder="Ask about the current security state…"><button id=send>Ask</button></div>
 </section>
</div>

<script>
const $=id=>document.getElementById(id);
function el(tag,cls,txt){const e=document.createElement(tag);if(cls)e.className=cls;if(txt!=null)e.textContent=txt;return e}
function riskColor(v){return v>=.7?'var(--crit)':v>=.4?'var(--med)':'var(--ok)'}
function mmss(s){s=Math.max(0,s|0);return (s/60|0)+':'+String(s%60).padStart(2,'0')}
const SEV={critical:4,high:3,medium:2,low:1};

function meter(v){
  const w=el('div','meter');
  const lbl=el('span','lbl','ML');
  const track=el('div','track');const fill=el('div','fill');
  fill.style.width=Math.round(v*100)+'%';fill.style.background=riskColor(v);
  track.appendChild(fill);
  const val=el('span','val',v.toFixed(2));val.style.color=riskColor(v);
  w.append(lbl,track,val);return w;
}

function renderIncidents(list){
  const box=$('incidents');box.replaceChildren();
  $('inc-count').textContent=list.length?list.length+' total':'';
  $('incidents-e').style.display=list.length?'none':'block';
  for(const i of list){
    const row=el('div','inc sev-'+i.severity);
    row.appendChild(el('div','accent'));
    const b=el('div','body');
    const top=el('div','top');
    top.appendChild(el('span','badge',i.kind.replace(/_/g,' ')));
    top.appendChild(el('span','ip',i.src_ip||''));
    (i.attack_ids||[]).forEach(a=>top.appendChild(el('span','chip',a)));
    top.appendChild(el('span','muted',i.count+' event'+(i.count==1?'':'s')));
    b.appendChild(top);
    if(i.ml_score!=null)b.appendChild(meter(Number(i.ml_score)));
    if(i.triage){
      const ex=el('div','explain',i.triage.summary);
      const s=el('span','src',i.triage.source);ex.appendChild(s);
      b.appendChild(ex);
    }
    row.appendChild(b);box.appendChild(row);
  }
}

function renderBlocked(list){
  const box=$('blocked');box.replaceChildren();
  $('blk-count').textContent=list.length?list.length:'';
  $('blocked-e').style.display=list.length?'none':'block';
  for(const b of list){
    const d=el('div','blk');
    const row=el('div','row');
    const sh=document.createElementNS('http://www.w3.org/2000/svg','svg');
    row.appendChild(el('span','ip',b.ip));
    row.appendChild(el('span','cd',mmss(b.remaining)));
    d.appendChild(row);
    const track=el('div','track');const bar=el('div','bar');
    const pct=b.ttl?Math.max(0,Math.min(100,100*b.remaining/b.ttl)):100;
    bar.style.width=pct+'%';track.appendChild(bar);d.appendChild(track);
    if(b.reason)d.appendChild(el('div','why',b.reason));
    box.appendChild(d);
  }
}

const ETYPE={ssh_auth_fail:'e-fail',ssh_invalid_user:'e-invalid',ssh_login_ok:'e-ok',http_request:'e-http'};
function renderEvents(list){
  const box=$('events');box.replaceChildren();
  $('evt-count').textContent=list.length?list.length+' recent':'';
  for(const e of list.slice(0,60)){
    const row=el('div','evt '+(ETYPE[e.event_type]||''));
    row.appendChild(el('span','t',(e.ts||'').slice(11,19)));
    row.appendChild(el('span','dot'));
    row.appendChild(el('span','ty',e.event_type.replace(/_/g,' ')));
    row.appendChild(el('span','ip',e.src_ip||''));
    row.appendChild(el('span','x',e.user||e.path||(e.status?('HTTP '+e.status):'')));
    box.appendChild(row);
  }
}

async function tick(){
  let s;try{const r=await fetch('/api/state');if(!r.ok)throw 0;s=await r.json()}
  catch(e){$('live').className='live stale';$('livetxt').textContent='pipeline offline';return}
  $('live').className='live';$('livetxt').textContent='live';
  $('updated').textContent='updated '+new Date().toLocaleTimeString();
  $('c-events').textContent=s.totals.events;
  $('c-incidents').textContent=s.totals.incidents;
  $('c-blocked').textContent=s.totals.blocked;
  $('c-blocked').className='v'+(s.totals.blocked?' danger':'');
  // threat level from worst active incident severity
  let worst=0,wname='low';for(const i of s.incidents){if(SEV[i.severity]>worst){worst=SEV[i.severity];wname=i.severity}}
  const names={0:['Nominal','no active threats','b-low'],1:['Low','reconnaissance seen','b-low'],
    2:['Elevated','suspicious activity','b-medium'],3:['High','active attack detected','b-high'],
    4:['Critical','multi-stage intrusion','b-critical']};
  const [lvl,sub,cls]=names[worst];
  $('c-worst').textContent=lvl;$('c-worst-sub').textContent=sub;
  const th=$('threat');th.textContent=lvl;th.className='threat '+cls;
  $('c-worst').style.color=worst>=3?'var(--crit)':worst==2?'var(--med)':'var(--ink)';
  renderIncidents(s.incidents);renderBlocked(s.blocked);renderEvents(s.events);
}
tick();setInterval(tick,2000);

// assistant
const chat=$('chat'),qbox=$('q'),send=$('send');
function bubbleYou(t){const m=el('div','msg you',t);chat.appendChild(m);chat.scrollTop=chat.scrollHeight}
function bubbleAI(){const m=el('div','msg ai');const w=el('div','who');
  w.appendChild(el('span',null,'◆ SentinelAI'));m.appendChild(w);
  const body=el('div',null,'thinking…');m.appendChild(body);chat.appendChild(m);chat.scrollTop=chat.scrollHeight;return{m,body,w}}
async function sendQ(q){
  if(!q)return;bubbleYou(q);const {m,body,w}=bubbleAI();send.disabled=true;
  try{const r=await fetch('/api/ask',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({question:q})});
    const d=await r.json();body.textContent=d.answer||d.error||'(no answer)';
    if(d.source)w.appendChild(el('span','src',d.source));
  }catch(e){m.className='msg ai err';body.textContent='assistant offline'}
  send.disabled=false;qbox.focus();
}
function ask(){const q=qbox.value.trim();qbox.value='';sendQ(q)}
send.onclick=ask;qbox.addEventListener('keydown',e=>{if(e.key==='Enter')ask()});
window.sendQ=sendQ;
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
