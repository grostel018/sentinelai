"""
response_policy.py — what to do about one SSH session, given who we think is typing.

    d = decide(belief, cset, hits, src_ip, n_commands, whitelist, cfg["operator"], verified=True, set_reason="")
    d.action   # "allow" | "watch" | "review" | "block"
    d.ttl      # seconds, 0 unless block
    d.reasons  # every step that shaped the decision, first the cost choice, then each rule that applied

Actions: allow = nothing; watch = keep scoring every command, nothing shown; review = flag it for a person
on the dashboard; block = short, self-expiring firewall block (the responder enforces whitelist + TTL
again on its own side).

1. Expected cost (Bayes decision): the action with the lowest sum over classes of belief(c) * cost(c, a),
   cost table in config.toml [operator.cost]. Ties go to the milder action.
2. Bait step: an obey or honeytoken-use hit raises the action to block, whatever the model thinks: the owner
   never touches bait (docs/story.md), so bait blocks anyone. A read is reported only (the owner may open
   their own files) and never raises anything.
3. Safety rules, in order. They can only lower the action, never raise it:
   rule 1  src_ip whitelisted (address or CIDR)           -> at most review (also caps a bait block)
   rule 2  "human" in the candidate set and no block-bait hit -> never block on the model alone (review).
           A block-bait hit lifts rule 2 (step 2 already chose block).
           human includes the owner; a class without training data is always in the set (operator_model)
   rule 3  block needs post-auth evidence: a block-bait hit or >= min_commands commands (enforced by rule 4,
           which caps the same case lower).
           Without a block-bait hit the set must exclude human (rule 2) but need not be a single class: mixing
           up script and ai_agent does not make a block wrong (lab notebook, Task 9)
   rule 4  fewer than min_commands commands and no block-bait hit -> at most watch
   rule 5  every operator-model block lasts ai_ttl_seconds (120 s)
   rule 6  verified=False (the recording matches no sshd login: its files are writable by the recorded user,
           auth.log is not) -> at most watch, whatever else holds. Forged recordings are stored, never acted on
There is no pty rule (Block 6, P1): how a session connected is not an input; a person who types is kept in
the candidate set by the model, and the two-key candidate set (operator_model) keeps a person who pastes in it
unless a typing-free timing model also says automation. set_reason, when given, says why the set is what it is.
Why cost + set: the cost choice depends on the probabilities, which a model does not calibrate;
the candidate set is a threshold on p_automation chosen from out-of-fold data, so it guards the one harmful
action, blocking a person (maybe the owner).

Stdlib only.
"""

import ipaddress
from dataclasses import dataclass

from sessions import CLASSES

ACTIONS = ("allow", "watch", "review", "block")
RANK = {a: i for i, a in enumerate(ACTIONS)}
BLOCK_BAIT_KINDS = frozenset({"obey", "honeytoken_use"})     # bait that proves an intruder; a read does not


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


def decide(belief, cset, hits, src_ip, n_commands, whitelist, cfg, verified=True, set_reason=""):
    _check(cfg)
    pol = cfg["policy"]
    ec = expected_costs(belief, cfg["cost"])
    action = min(ACTIONS, key=lambda a: (ec[a], RANK[a]))
    top = max(CLASSES, key=lambda c: belief.get(c, 0.0))
    reasons = [f"expected cost picks {action} (top belief {top} {belief.get(top, 0.0):.2f}; " +
               ", ".join(f"{a} {ec[a]:.2f}" for a in ACTIONS) + ")"]
    if set_reason:
        reasons.append(set_reason)

    def cap(limit, why):
        nonlocal action
        if RANK[action] > RANK[limit]:
            reasons.append(f"{why} -> {action} lowered to {limit}")
            action = limit

    min_cmd = pol["min_commands"]
    all_hits = hits
    hits = [h for h in all_hits if h.kind in BLOCK_BAIT_KINDS]
    if len(hits) < len(all_hits):
        reasons.append("bait read seen (not a block trigger)")
    if hits:
        kinds = ", ".join(sorted({h.kind for h in hits}))
        if RANK[action] < RANK["block"]:
            reasons.append(f"bait step: block-bait hit ({kinds}): bait blocks anyone -> {action} raised to block")
            action = "block"
        else:
            reasons.append(f"bait step: block-bait hit ({kinds}): bait blocks anyone")
    if whitelisted(src_ip, whitelist):
        cap("review", f"rule 1: {src_ip} is whitelisted, never blocked")
    if "human" in cset:
        if hits:
            reasons.append(f"rule 2: human is in the set {{{', '.join(sorted(cset))}}} but a block-bait hit "
                           f"was seen, so rule 2 does not cap it")
        else:
            cap("review", f"rule 2: human is in the set {{{', '.join(sorted(cset))}}} and no block-bait hit, "
                          f"never blocked on the model alone")
    # rule 3's evidence test (a bait hit or >= min_cmd commands) fails exactly when rule 4 applies, and
    # rule 4 caps lower (watch), so one check enforces both
    if n_commands < min_cmd and not hits:
        cap("watch", f"rule 4 (and 3): only {n_commands} command(s) and no block-bait hit, no post-auth evidence")
    if not verified:
        cap("watch", "rule 6: recording not matched to an sshd login (unverified), never acted on")

    ttl = 0
    if action == "block":
        ttl = pol["ai_ttl_seconds"]
        what = f"{len(hits)} bait hit(s)" if hits else f"{n_commands} commands"
        reasons.append(f"rule 3: set {{{', '.join(sorted(cset))}}}; evidence: {what}")
        reasons.append(f"rule 5: operator-model blocks last {ttl} s")
    return Decision(action, ttl, tuple(reasons))
