"""
responder.py — policy + enforcement: decide whether an incident gets its source IP blocked.

Two deciders (docs/adr/ADR-003-ai-decisions.md):
  * RULES decide clear-cut attacks (incident kind and severity, from config.toml).
  * The AI decides the grey zone the rules cannot see: an `ml_anomaly` whose classifier
    P(attack) is at or above `ai_block_prob` (calibrated in ml_train.py) is blocked for a SHORT
    time (`ai_ttl_seconds`) so a mistake heals itself; anything less is marked `review` for a
    human. Set `ai_decisions = false` for advisory-only ML (detect and explain, never block).
The LLM never decides: its text explains decisions after they are made.

The firewall is changed only through the root helper sentinel-nft, which enforces the
whitelist and TTL limits again on its own side.
"""

import json
import subprocess
import time

AI_TTL_MAX = 120    # safety rule (plan, Global Constraints): an AI-decided block never lasts longer

DEFAULTS = {
    "enabled": True,
    "dry_run": False,
    "block_kinds": ["ssh_bruteforce", "recon_and_bruteforce", "ssh_user_enum"],
    "ttl_seconds": {"ssh_bruteforce": 300, "ssh_user_enum": 300, "recon_and_bruteforce": 900, "web_recon": 120},
    "helper": ["sudo", "-n", "/usr/local/sbin/sentinel-nft"],
    "ai_decisions": True,
    "ai_block_prob": 0.6,     # P(attack) at/above this -> the AI blocks on its own (model's calibrated value wins)
    "ai_ttl_seconds": 120,    # ...but only briefly: an AI block always expires quickly
    "kill_sessions": True,    # Block 8 (U1): a block also closes the address's open sessions (else they only freeze)
}


class Responder:
    def __init__(self, cfg=None, run=subprocess.run, clock=time.time):
        self.cfg = {**DEFAULTS, **(cfg or {})}
        self.run = run
        self.clock = clock
        self._until = {}   # ip -> wall-clock expiry of the longest block we issued

    def decide(self, incident):
        """Return (decision, ttl, reason, decided_by). decision is block | review | none."""
        if not self.cfg["enabled"]:
            return "none", 0, "response disabled", "rules"
        if incident.kind in self.cfg["block_kinds"]:
            ttl = int(self.cfg["ttl_seconds"].get(incident.kind, 300))
            return "block", ttl, f"rule: {incident.kind} ({incident.severity}) blocks for {ttl}s", "rules"
        if self.cfg["ai_decisions"] and incident.risk is not None:
            p, need = incident.attack_prob, self.cfg["ai_block_prob"]
            if p is None:
                return "review", 0, "AI: anomaly but no classifier loaded, flagged for human review", "ai"
            if p >= need:
                ttl = min(int(self.cfg["ai_ttl_seconds"]), AI_TTL_MAX)   # config may lower the cap, never raise it
                return ("block", ttl, f"AI: P(attack) {p:.2f} >= {need:g}, short block for {ttl}s "
                        f"(expires on its own)", "ai")
            return "review", 0, f"AI: P(attack) {p:.2f} < {need:g}, unusual but not clearly an attack: human review", "ai"
        return "none", 0, f"{incident.kind} is monitored, not blocked", "rules"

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
        decision, ttl, reason, decided_by = self.decide(incident)
        record = {"ip": incident.src_ip, "kind": incident.kind, "decision": decision, "ttl": ttl,
                  "reason": reason, "decided_by": decided_by, "ok": True, "detail": None}
        if decision != "block":
            return record
        # Re-blocking resets the nftables timer, so a shorter block (e.g. a 120 s AI block after a
        # 300 s rule block) would SHORTEN the existing one. Never do that: keep the longer block.
        now = self.clock()
        if self._until.get(incident.src_ip, 0) >= now + ttl:
            left = int(self._until[incident.src_ip] - now)
            record.update(decision="none", ttl=0, reason=f"{reason}; already blocked for {left}s more, kept")
            return record
        return self._commit(record, incident.src_ip, ttl, now)

    def respond_operator(self, ip, ttl, reason, session_id=None):
        """Block for the operator model (response_policy already applied its rules). Same guarantees as
        respond(): TTL capped at AI_TTL_MAX, never shortens a longer block, dry_run honoured."""
        ttl = min(int(ttl), AI_TTL_MAX)
        record = {"ip": ip, "kind": "operator", "decision": "block", "ttl": ttl, "reason": reason,
                  "decided_by": "ai", "ok": True, "detail": None, "session_id": session_id}
        if not self.cfg["enabled"]:
            record.update(decision="none", ttl=0, detail="response disabled")
            return record
        now = self.clock()
        if self._until.get(ip, 0) >= now + ttl:
            left = int(self._until[ip] - now)
            record.update(decision="none", ttl=0, detail=f"already blocked for {left}s more, kept")
            return record
        return self._commit(record, ip, ttl, now)

    def _commit(self, record, ip, ttl, now):
        """Dry run or real block; the expiry is remembered only for a block that holds (audit 2026-12-09: a failed
        block used to be remembered, so every later block of the address was skipped as 'already blocked')."""
        if self.cfg["dry_run"]:
            self._until[ip] = now + ttl
            record["detail"] = "dry run: firewall not changed"
            return record
        record = self._apply_block(record, ip, ttl)
        if record["decision"] == "block":
            self._until[ip] = now + ttl
        return record

    def remember(self, ip, until):
        """A block the firewall already holds (restored at startup): never shorten it (audit 2026-12-09)."""
        self._until[ip] = max(self._until.get(ip, 0), until)

    def _apply_block(self, record, ip, ttl):
        result = self.block(ip, ttl)
        record["ok"] = bool(result.get("ok"))
        if not record["ok"]:
            record["decision"] = "block_failed"
            record["detail"] = result.get("detail")
        elif result.get("kill_error"):
            record["detail"] = f"close failed: {result['kill_error']}"
        elif "killed" in result:
            record["detail"] = f"closed {int(result['killed'])} open session(s)"
        return record

    def setup(self):
        return self._helper("setup")

    def block(self, ip, ttl):
        kill = ("--kill",) if self.cfg["kill_sessions"] else ()
        return self._helper("block", ip, "--ttl", str(ttl), *kill)

    def blocked(self):
        result = self._helper("list")
        return result.get("blocked", []) if result.get("ok") else None

    def unblock(self, ip):
        return self._helper("unblock", ip)
