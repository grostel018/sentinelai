"""
response_policy.py — what to do about one SSH session, given who we think is typing.

    d = decide(belief, cset, hits, src_ip, n_commands, whitelist, cfg["operator"])
    d.action   # "allow" | "watch" | "review" | "block"
    d.ttl      # seconds, 0 unless block
    d.reasons  # every step that shaped the decision, first the cost choice, then each rule that applied

Actions: allow = nothing; watch = keep scoring every command, nothing shown; review = flag it for a person
on the dashboard; block = short, self-expiring firewall block (the responder enforces whitelist + TTL
again on its own side).

1. Expected cost (Bayes decision): the action with the lowest sum over classes of belief(c) * cost(c, a),
   cost table in config.toml [operator.cost]. Ties go to the milder action.
2. Safety rules, in order. They can only lower the action, never raise it:
   rule 1  src_ip whitelisted (address or CIDR)           -> at most review
   rule 2  "owner" in the conformal set                   -> never block (review)
   rule 3  block needs post-auth evidence: a bait hit or >= min_commands commands (enforced by rule 4,
           which caps the same case lower).
           The set must exclude the owner (rule 2) but need not be a single class: with the deployed
           per-class qhat, ai_agent is in every set, and mixing up two intruder classes does not make a
           block wrong (lab notebook, Task 9; changed from the plan's singleton rule)
   rule 4  fewer than min_commands commands and no bait hit -> at most watch
   rule 5  every operator-model block lasts ai_ttl_seconds (120 s)
Why cost + set: the cost choice depends on the probabilities, which a random forest does not calibrate;
the conformal set is distribution-free, so it guards the one harmful action, blocking the owner.

Stdlib only.
"""

import ipaddress
from dataclasses import dataclass

from sessions import CLASSES

ACTIONS = ("allow", "watch", "review", "block")
RANK = {a: i for i, a in enumerate(ACTIONS)}


@dataclass(frozen=True)
class Decision:
    action: str
    ttl: int
    reasons: tuple[str, ...]


def _check(cfg):
    cost = cfg.get("cost", {})
    for c in CLASSES:
        row = cost.get(c)
        if not isinstance(row, dict) or set(row) != set(ACTIONS) or \
                not all(isinstance(v, (int, float)) for v in row.values()):
            raise ValueError(f"[operator.cost] needs a number for every action {ACTIONS} for class {c!r}")
    pol = cfg.get("policy", {})
    for key in ("min_commands", "ai_ttl_seconds"):
        if not isinstance(pol.get(key), int) or pol[key] < 0:
            raise ValueError(f"[operator.policy] {key} must be a non-negative integer")


def expected_costs(belief, cost):
    return {a: sum(belief.get(c, 0.0) * cost[c][a] for c in CLASSES) for a in ACTIONS}


def whitelisted(ip, whitelist):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True                     # not an address we could block safely: treat as protected
    for entry in whitelist:
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def decide(belief, cset, hits, src_ip, n_commands, whitelist, cfg):
    _check(cfg)
    pol = cfg["policy"]
    ec = expected_costs(belief, cfg["cost"])
    action = min(ACTIONS, key=lambda a: (ec[a], RANK[a]))
    top = max(CLASSES, key=lambda c: belief.get(c, 0.0))
    reasons = [f"expected cost picks {action} (top belief {top} {belief.get(top, 0.0):.2f}; " +
               ", ".join(f"{a} {ec[a]:.2f}" for a in ACTIONS) + ")"]

    def cap(limit, why):
        nonlocal action
        if RANK[action] > RANK[limit]:
            reasons.append(f"{why} -> {action} lowered to {limit}")
            action = limit

    min_cmd = pol["min_commands"]
    if whitelisted(src_ip, whitelist):
        cap("review", f"rule 1: {src_ip} is whitelisted, never blocked")
    if "owner" in cset:
        cap("review", f"rule 2: owner is in the conformal set {{{', '.join(sorted(cset))}}}, never blocked")
    # rule 3's evidence test (a bait hit or >= min_cmd commands) fails exactly when rule 4 applies, and
    # rule 4 caps lower (watch), so one check enforces both
    if n_commands < min_cmd and not hits:
        cap("watch", f"rule 4 (and 3): only {n_commands} command(s) and no bait hit, no post-auth evidence")

    ttl = 0
    if action == "block":
        ttl = pol["ai_ttl_seconds"]
        what = f"{len(hits)} bait hit(s)" if hits else f"{n_commands} commands"
        reasons.append(f"rule 3: set {{{', '.join(sorted(cset))}}} excludes owner; evidence: {what}")
        reasons.append(f"rule 5: operator-model blocks last {ttl} s")
    return Decision(action, ttl, tuple(reasons))
