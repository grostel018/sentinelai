#!/usr/bin/env python3
"""
sentinel-nft — the ONLY privileged part of SentinelAI.

Installed root-owned at /usr/local/sbin/sentinel-nft and run through one sudoers line.
Everything else in SentinelAI runs as a normal user and asks this program to change the
firewall. It can do exactly four things and nothing else:

    sentinel-nft setup                    create the nftables table, set and drop rule
    sentinel-nft block IP [--ttl SECONDS] [--kill]
                                          add IP to the blocklist; the kernel removes it when the TTL ends.
                                          --kill also closes IP's open TCP sockets (ss -K), so a session that
                                          was open at the block ends instead of freezing and resuming at expiry
    sentinel-nft unblock IP               remove IP from the blocklist
    sentinel-nft list                     show blocked IPs and seconds left (JSON)

Safety rules, enforced here and not in the caller:
  * IP must be a plain IPv4 address (no networks, hostnames, IPv6, loopback, multicast, unspecified)
  * IPs in /etc/sentinel/whitelist (addresses or CIDR ranges) can never be blocked
  * TTL is limited to 10..3600 seconds, so a wrong block always heals itself
  * nft and ss are called with an argument list, never through a shell; input is never spliced into a command
  * --kill runs only after the IP passed every check above and the block is in place; a failed kill never
    undoes the block

Self-contained on purpose: the installed root copy imports nothing from the repository.
"""

import argparse
import ipaddress
import json
import subprocess
import sys

NFT = "/usr/sbin/nft"
SS = "/usr/bin/ss"
FAMILY, TABLE, SET, CHAIN = "inet", "sentinel", "blocklist", "input"
WHITELIST_FILE = "/etc/sentinel/whitelist"
MIN_TTL, MAX_TTL, DEFAULT_TTL = 10, 3600, 600

RULESET = f"""
add table {FAMILY} {TABLE}
add set {FAMILY} {TABLE} {SET} {{ type ipv4_addr; flags timeout; }}
add chain {FAMILY} {TABLE} {CHAIN} {{ type filter hook input priority -10; policy accept; }}
flush chain {FAMILY} {TABLE} {CHAIN}
add rule {FAMILY} {TABLE} {CHAIN} ip saddr @{SET} drop
"""


class Refused(Exception):
    """The request breaks a safety rule."""


def parse_ip(text):
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        raise Refused(f"not a plain IPv4 address: {text!r}")
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise Refused(f"refusing special address {ip}")
    return ip


def load_whitelist(path=WHITELIST_FILE):
    nets = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if line:
                    try:
                        nets.append(ipaddress.ip_network(line, strict=False))
                    except ValueError:     # a typo must refuse cleanly (JSON), not crash with a traceback
                        raise Refused(f"whitelist {path}: bad entry {line!r}; refusing to run")
    except FileNotFoundError:
        raise Refused(f"whitelist {path} is missing; refusing to run without one")
    return nets


def check_ttl(ttl):
    if not MIN_TTL <= ttl <= MAX_TTL:
        raise Refused(f"ttl must be {MIN_TTL}..{MAX_TTL} seconds, got {ttl}")
    return ttl


def run_nft(run, args, stdin=None):
    return run([NFT, *args], input=stdin, capture_output=True, text=True)


def cmd_setup(run, _args, _wl):
    p = run_nft(run, ["-f", "-"], stdin=RULESET)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or "nft setup failed")
    return {"ok": True, "action": "setup"}


def cmd_block(run, args, wl):
    ip = parse_ip(args.ip)
    ttl = check_ttl(args.ttl)
    for net in wl:
        if ip in net:
            raise Refused(f"{ip} is whitelisted ({net})")
    # Delete first so a repeated block refreshes the timer (adding an existing element does not).
    run_nft(run, ["delete", "element", FAMILY, TABLE, SET, f"{{ {ip} }}"])
    p = run_nft(run, ["add", "element", FAMILY, TABLE, SET, f"{{ {ip} timeout {ttl}s }}"])
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or "nft add failed (run 'sentinel-nft setup' first?)")
    result = {"ok": True, "action": "block", "ip": str(ip), "ttl": ttl}
    if getattr(args, "kill", False):
        result.update(kill_sockets(run, ip))
    return result


def kill_sockets(run, ip):
    """Close every TCP socket whose peer is ip (needs CONFIG_INET_DIAG_DESTROY). ss prints a header line, then one
    line per socket it closed. A failure is reported, never raised: the block above already holds."""
    try:
        p = run([SS, "-K", "-t", "-n", "dst", str(ip)], capture_output=True, text=True)
    except OSError as e:
        return {"killed": 0, "kill_error": f"{SS}: {e}"[:200]}
    if p.returncode != 0:
        return {"killed": 0, "kill_error": ((p.stderr or p.stdout or "").strip() or f"ss exit {p.returncode}")[:200]}
    lines = [l for l in (p.stdout or "").splitlines() if l.strip()]
    return {"killed": max(0, len(lines) - 1)}


def cmd_unblock(run, args, _wl):
    ip = parse_ip(args.ip)
    p = run_nft(run, ["delete", "element", FAMILY, TABLE, SET, f"{{ {ip} }}"])
    if p.returncode != 0:
        if "No such file" in p.stderr or "does not exist" in p.stderr:
            return {"ok": True, "action": "unblock", "ip": str(ip), "was_blocked": False}
        raise RuntimeError(p.stderr.strip() or "nft delete failed")
    return {"ok": True, "action": "unblock", "ip": str(ip), "was_blocked": True}


def parse_blocked(nft_json):
    out = []
    for item in nft_json.get("nftables", []):
        for el in item.get("set", {}).get("elem", []):
            if isinstance(el, dict):
                el = el.get("elem", el)
            if isinstance(el, dict):
                out.append({"ip": el.get("val"), "expires_in": el.get("expires"), "ttl": el.get("timeout")})
            else:
                out.append({"ip": el, "expires_in": None, "ttl": None})
    return out


def cmd_list(run, _args, _wl):
    p = run_nft(run, ["-j", "list", "set", FAMILY, TABLE, SET])
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or "nft list failed (run 'sentinel-nft setup' first?)")
    return {"ok": True, "action": "list", "blocked": parse_blocked(json.loads(p.stdout))}


def build_parser():
    ap = argparse.ArgumentParser(prog="sentinel-nft", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("setup")
    b = sub.add_parser("block")
    b.add_argument("ip")
    b.add_argument("--ttl", type=int, default=DEFAULT_TTL)
    b.add_argument("--kill", action="store_true", help="also close IP's open TCP sockets (ss -K)")
    u = sub.add_parser("unblock")
    u.add_argument("ip")
    sub.add_parser("list")
    return ap


COMMANDS = {"setup": cmd_setup, "block": cmd_block, "unblock": cmd_unblock, "list": cmd_list}


def main(argv=None, run=subprocess.run, whitelist_path=WHITELIST_FILE):
    args = build_parser().parse_args(argv)
    try:
        wl = load_whitelist(whitelist_path) if args.cmd == "block" else []
        result = COMMANDS[args.cmd](run, args, wl)
    except Refused as e:
        print(json.dumps({"ok": False, "error": "refused", "detail": str(e)}))
        return 2
    except (RuntimeError, json.JSONDecodeError) as e:
        print(json.dumps({"ok": False, "error": "nft", "detail": str(e)}))
        return 3
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
