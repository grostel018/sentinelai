# ADR-002: How SentinelAI changes the firewall

**Status:** accepted · **Date:** 2026-10-17 · **Replaces:** the "root daemon on a Unix socket" idea in the master plan (ADR-3) for the prototype

## Context
SentinelAI must block an attacking IP automatically and remove the block later. Changing the firewall needs root, and the rest of SentinelAI (log reading, detection, dashboard, ML, LLM) should not run as root. A wrongly blocked address could lock out the person running the demo.

## Options considered
1. **A root daemon on a Unix socket.** The usual design for privilege separation. The socket permissions are the access control. More moving parts: a service to write, install and keep running, and the socket becomes the attack surface.
2. **A small root-owned helper run through one sudoers line.** No long-running root process. The helper validates every request. Simple to audit, but safe only if the validation is strict and the sudoers line has no loose wildcards.
3. **Running everything as root.** Rejected: one bug anywhere would be a root bug.

## Decision
Option 2 for the prototype: `/usr/local/sbin/sentinel-nft` (source: `victim/sentinel_nft.py`), plus one sudoers line that lets the SentinelAI user run exactly that program as root. The helper:

- accepts only `setup`, `block`, `unblock` and `list`;
- accepts only a plain IPv4 address (no networks, hostnames, IPv6, loopback, multicast, unspecified);
- refuses any address in `/etc/sentinel/whitelist` (host and victim are listed) and refuses to run if the whitelist is missing;
- limits the block time to 10–3600 seconds, so a mistaken block always heals itself;
- calls `nft` with an argument list, never through a shell.

Blocks are kept in an nftables **set with the `timeout` flag**. The kernel removes each element when its timeout ends, so expiry does not depend on SentinelAI staying alive. SentinelAI still records every block in its own database and, at startup, compares the database with `sentinel-nft list` to repair any difference.

## Why
Web research on this design found that the timeout flag is the standard way to build an expiring blocklist in nftables, and that both a sudoers wrapper and a root socket daemon are accepted patterns. The deciding factors were time (about two weeks to a working demo) and the fact that the wrapper keeps every safety rule in one small file that is easy to review and test.

## Consequences
- The user that runs SentinelAI can block or unblock any non-whitelisted IPv4 address. That is the intended capability, and it cannot run other commands as root through this path.
- If the wrapper file is ever writable by a non-root user, the protection is gone; the installer copies it root-owned (0755).
- Repeating a block deletes and re-adds the element, which refreshes the timer.
- Hardening path after the prototype: replace the wrapper with a socket daemon that checks the caller's identity, as the master plan describes.
- Verify on the real victim before relying on it: the exact `nft` JSON shape used by `list`, and that Ubuntu's firewall configuration does not conflict with the `inet sentinel` table.

## Sources
- [nftables wiki: Element timeouts](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts)
- [nftables wiki: Updating sets from the packet path](https://wiki.nftables.org/wiki-nftables/index.php/Updating_sets_from_the_packet_path)
- [oslo.privsep daemon design (privilege separation pattern)](https://docs.openstack.org/oslo.privsep/stein/reference/api/oslo_privsep.daemon.html)
