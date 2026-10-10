#!/usr/bin/env python3
"""
parser.py — turn raw log lines into Event objects (see docs/adr/ADR-001-event-schema.md).

SSH (auth.log, journald ISO8601 format):
  Failed password for [invalid user] <user> from <ip> port <n> ssh2   -> ssh_auth_fail
  Invalid user <user> from <ip> port <n>                              -> ssh_invalid_user
  Accepted password|publickey for <user> from <ip> port <n> ssh2      -> ssh_login_ok

Not parsed (returns None): PAM "authentication failure" lines. Each failed attempt logs
both a PAM line and a "Failed password" line, so counting both would double every attempt.

Usernames are chosen by the attacker, so every pattern is anchored to the line end and
takes the LAST " from <ip> port <n>"; a username such as "x from 6.6.6.6 port 1 ssh2"
cannot spoof the source IP.
"""

import ipaddress
import re
from datetime import datetime
from typing import Optional

from events import (Event, SSH, SSH_AUTH_FAIL, SSH_INVALID_USER, SSH_LOGIN_OK)

# <ts> <host> sshd[-session][pid]: <message>
_SSH_PREFIX = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\S+) (?P<host>\S+) sshd(?:-session)?\[\d+\]: (?P<msg>.*)$"
)

_FAILED = re.compile(r"^Failed password for (?:invalid user )?(?P<user>.+) from (?P<ip>\S+) port \d+ ssh2$")
_INVALID = re.compile(r"^Invalid user (?P<user>.*) from (?P<ip>\S+) port \d+$")
_ACCEPTED = re.compile(r"^Accepted (?:password|publickey) for (?P<user>.+) from (?P<ip>\S+) port \d+ ssh2(?:: .*)?$")

_RULES = ((_FAILED, SSH_AUTH_FAIL), (_INVALID, SSH_INVALID_USER), (_ACCEPTED, SSH_LOGIN_OK))


def _valid_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def parse_ssh_line(line: str) -> Optional[Event]:
    m = _SSH_PREFIX.match(line.rstrip("\r\n"))
    if not m:
        return None
    for pattern, event_type in _RULES:
        hit = pattern.match(m["msg"])
        if not hit:
            continue
        if not _valid_ip(hit["ip"]):
            return None
        try:
            ts = datetime.fromisoformat(m["ts"])
        except ValueError:
            return None
        if ts.tzinfo is None:
            return None
        return Event(ts=ts, source=SSH, event_type=event_type, src_ip=hit["ip"],
                     user=hit["user"], host=m["host"], raw=line.rstrip("\r\n"))
    return None


def parse_line(line: str) -> Optional[Event]:
    """Parse any supported log line; None if unrecognised."""
    return parse_ssh_line(line)
