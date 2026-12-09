"""
reconcile.py — startup repair between SentinelAI's database and the live firewall.

The kernel's nftables set is the source of truth for which blocks are active (it expires
them itself). The database is the record of what SentinelAI decided. At startup:

  * the nftables table is (re)created, because a VM reboot wipes it
  * a block the database says should still be active but the firewall lost is re-applied
    for its remaining time (skipped if under the helper's 10 s minimum)
  * a block on the firewall that the database does not know about is kept (the kernel
    expires it) and recorded, so the dashboard shows it
"""

import db

MIN_TTL = 10
MAX_TTL = 3600


def expected_blocks(conn):
    """ip -> epoch until which the database expects it to be blocked."""
    until = {}
    # a dry run (replay, --no-block, the fail2ban benchmark pass) never touched the firewall: it is not restored
    # (audit 2026-12-09: the benchmark DB shows two dry-run blocks re-applied for real at the next start)
    rows = conn.execute("SELECT ip, at_epoch, ttl FROM actions WHERE ok = 1 AND decision IN"
                        " ('block', 'restored', 'adopted') AND COALESCE(detail, '') NOT LIKE 'dry run%'")
    for r in rows:
        until[r["ip"]] = max(until.get(r["ip"], 0), r["at_epoch"] + r["ttl"])
    return until


def reconcile(conn, responder, now):
    summary = {"setup_ok": False, "restored": [], "adopted": [], "error": None}
    if responder.cfg["dry_run"] or not responder.cfg["enabled"]:
        summary["setup_ok"] = True
        return summary

    summary["setup_ok"] = bool(responder.setup().get("ok"))
    live = responder.blocked()
    if live is None:
        summary["error"] = "could not read the firewall"
        return summary
    live_ips = {b["ip"] for b in live}
    expected = expected_blocks(conn)

    for b in live:                     # the responder must never shorten a block that survived the restart
        if b.get("expires_in"):
            responder.remember(b["ip"], now + int(b["expires_in"]))
    for ip, until in sorted(expected.items()):
        remaining = int(until - now)
        if ip in live_ips or remaining < MIN_TTL:
            continue
        ttl = min(remaining, MAX_TTL)
        result = responder.block(ip, ttl)
        if result.get("ok"):
            responder.remember(ip, now + ttl)
        db.insert_action(conn, None, {"ip": ip, "decision": "restored", "ttl": ttl, "ok": bool(result.get("ok")),
                                      "reason": "restored after restart", "detail": result.get("detail")}, now)
        summary["restored"].append(ip)

    for b in live:
        if expected.get(b["ip"], 0) < now:
            ttl = int(b.get("expires_in") or 0)
            db.insert_action(conn, None, {"ip": b["ip"], "decision": "adopted", "ttl": ttl, "ok": True,
                                          "reason": "found on the firewall at startup", "detail": None}, now)
            summary["adopted"].append(b["ip"])
    return summary
