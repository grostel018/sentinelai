"""
responder.py — policy + enforcement: decide whether an incident gets its source IP blocked.

The decision is made by RULES only (incident kind and severity, from config.toml).
The ML score and the LLM's recommended action are advisory: they are stored and shown,
but they can never cause or prevent a block (safety design, see docs/adr/ADR-002).

The firewall is changed only through the root helper sentinel-nft, which enforces the
whitelist and TTL limits again on its own side.
"""

import json
import subprocess

DEFAULTS = {
    "enabled": True,
    "dry_run": False,
    "block_kinds": ["ssh_bruteforce", "recon_and_bruteforce", "ssh_user_enum"],
    "ttl_seconds": {"ssh_bruteforce": 300, "ssh_user_enum": 300, "recon_and_bruteforce": 900, "web_recon": 120},
    "helper": ["sudo", "-n", "/usr/local/sbin/sentinel-nft"],
}


class Responder:
    def __init__(self, cfg=None, run=subprocess.run):
        self.cfg = {**DEFAULTS, **(cfg or {})}
        self.run = run

    def decide(self, incident):
        """Return (should_block, ttl, reason)."""
        if not self.cfg["enabled"]:
            return False, 0, "response disabled"
        if incident.kind not in self.cfg["block_kinds"]:
            return False, 0, f"{incident.kind} is monitored, not blocked"
        ttl = int(self.cfg["ttl_seconds"].get(incident.kind, 300))
        return True, ttl, f"{incident.kind} ({incident.severity}) blocks for {ttl}s"

    def _helper(self, *args):
        try:
            p = self.run([*self.cfg["helper"], *args], capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired) as e:
            return {"ok": False, "error": "helper", "detail": str(e)}
        try:
            return json.loads(p.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {"ok": False, "error": "helper", "detail": (p.stderr or p.stdout).strip()[:300]}

    def respond(self, incident):
        """Apply the policy to one incident. Returns an action record (always, even when not blocking)."""
        should, ttl, reason = self.decide(incident)
        record = {"ip": incident.src_ip, "kind": incident.kind, "decision": "block" if should else "none",
                  "ttl": ttl, "reason": reason, "ok": True, "detail": None}
        if not should:
            return record
        if self.cfg["dry_run"]:
            record["detail"] = "dry run: firewall not changed"
            return record
        result = self.block(incident.src_ip, ttl)
        record["ok"] = bool(result.get("ok"))
        if not record["ok"]:
            record["decision"] = "block_failed"
            record["detail"] = result.get("detail")
        return record

    def setup(self):
        return self._helper("setup")

    def block(self, ip, ttl):
        return self._helper("block", ip, "--ttl", str(ttl))

    def blocked(self):
        result = self._helper("list")
        return result.get("blocked", []) if result.get("ok") else None

    def unblock(self, ip):
        return self._helper("unblock", ip)
