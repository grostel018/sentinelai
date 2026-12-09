#!/usr/bin/env python3
"""
parser.py — turn raw log lines into Event objects (see docs/adr/ADR-001-event-schema.md).

SSH (auth.log, journald ISO8601 format):
  Failed password|keyboard-interactive/pam for [invalid user] <user> from <ip> port <n> ssh2  -> ssh_auth_fail
  Invalid user <user> from <ip> port <n>                              -> ssh_invalid_user
  Accepted password|publickey|keyboard-interactive/pam for <user> from <ip> port <n> ssh2
                                                                      -> ssh_login_ok (keeps the port)

nginx (access.log, combined format):
  <ip> - - [10/Oct/2026:20:00:06 +0300] "<method> <path> <proto>" <status> <bytes> "<referer>" "<ua>"
  -> http_request. A request line that is not "<method> <path> <proto>" (e.g. "garbage")
  still yields an event with method/path = None, because the status and IP are still a signal.

Folded lines: "message repeated N times: [ <message>]" (rsyslog RepeatedMsgReduction) -> parse_line_counted gives
the inner event and N.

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

from datetime import timezone, timedelta

from events import (Event, SSH, NGINX, SSH_AUTH_FAIL, SSH_INVALID_USER, SSH_LOGIN_OK, HTTP_REQUEST)

# <ts> <host> sshd[-session][pid]: <message>
_SSH_PREFIX = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\S+) (?P<host>\S+) sshd(?:-session)?\[\d+\]: (?P<msg>.*)$"
)

# keyboard-interactive/pam: what sshd logs when password logins go through PAM (KbdInteractiveAuthentication yes);
# without it such logins never verified a recording and such failures never counted (audit 2026-12-09)
_METHOD = r"(?:password|keyboard-interactive/pam)"
_FAILED = re.compile(r"^Failed " + _METHOD + r" for (?:invalid user )?(?P<user>.+) from (?P<ip>\S+) port \d+ ssh2$")
_INVALID = re.compile(r"^Invalid user (?P<user>.*) from (?P<ip>\S+) port \d+$")
_ACCEPTED = re.compile(r"^Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>.+) from (?P<ip>\S+) "
                       r"port (?P<port>\d+) ssh2(?:: .*)?$")

_RULES = ((_FAILED, SSH_AUTH_FAIL), (_INVALID, SSH_INVALID_USER), (_ACCEPTED, SSH_LOGIN_OK))
# rsyslog's RepeatedMsgReduction folds identical lines (same pid and port: several guesses on one connection)
_REPEATED = re.compile(r"^message repeated (?P<n>\d{1,12}) times: \[ ?(?P<msg>.*)\]$")
MAX_REPEAT = 1000          # a forged huge count must not turn one log line into a million events


def _valid_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _port(hit):
    """Client port of an Accepted line (only that pattern captures it), else None."""
    port = hit.groupdict().get("port")
    return int(port) if port else None


def parse_ssh_line(line: str) -> Optional[Event]:
    return _parse_ssh(line)[0]


def _parse_ssh(line):
    """(Event or None, how many times it happened)."""
    m = _SSH_PREFIX.match(line.rstrip("\r\n"))
    if not m:
        return None, 0
    msg, times = m["msg"], 1
    rep = _REPEATED.match(msg)
    if rep:
        msg, times = rep["msg"], min(int(rep["n"]), MAX_REPEAT)
    for pattern, event_type in _RULES:
        hit = pattern.match(msg)
        if not hit:
            continue
        if not _valid_ip(hit["ip"]):
            return None, 0
        try:
            ts = datetime.fromisoformat(m["ts"])
        except ValueError:
            return None, 0
        if ts.tzinfo is None:
            return None, 0
        return Event(ts=ts, source=SSH, event_type=event_type, src_ip=hit["ip"],
                     user=hit["user"], host=m["host"], src_port=_port(hit),
                     raw=line.rstrip("\r\n")), times
    return None, 0


_NGINX = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3}) (?:\d+|-) '
    r'"[^"]*" "(?P<ua>[^"]*)"$'
)
_NGINX_TS = re.compile(r"^(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$")
_REQUEST = re.compile(r"^(?P<method>[A-Z]+) (?P<path>\S+) HTTP/\d(?:\.\d)?$")
_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}


def _nginx_ts(text: str) -> Optional[datetime]:
    # Manual month map: strptime %b depends on the system locale.
    m = _NGINX_TS.match(text)
    if not m or m[2] not in _MONTHS:
        return None
    d, mon, y, hh, mm, ss, sign, oh, om = m.groups()
    offset = timedelta(hours=int(oh), minutes=int(om)) * (1 if sign == "+" else -1)
    try:
        return datetime(int(y), _MONTHS[mon], int(d), int(hh), int(mm), int(ss), tzinfo=timezone(offset))
    except ValueError:
        return None


def parse_nginx_line(line: str) -> Optional[Event]:
    line = line.rstrip("\r\n")
    m = _NGINX.match(line)
    if not m or not _valid_ip(m["ip"]):
        return None
    ts = _nginx_ts(m["ts"])
    if ts is None:
        return None
    req = _REQUEST.match(m["req"])
    ua = m["ua"]
    return Event(ts=ts, source=NGINX, event_type=HTTP_REQUEST, src_ip=m["ip"],
                 method=req["method"] if req else None, path=req["path"] if req else None,
                 status=int(m["status"]), user_agent=None if ua == "-" else ua, raw=line)


def parse_line(line: str) -> Optional[Event]:
    """Parse any supported log line; None if unrecognised."""
    return parse_ssh_line(line) or parse_nginx_line(line)


def parse_line_counted(line: str):
    """(Event, how many times it happened): more than 1 only for a folded "message repeated N times: [ ... ]"
    line, so every folded guess still counts (audit 2026-12-09 bug 60). (None, 0) if unrecognised."""
    event, times = _parse_ssh(line)
    if event is not None:
        return event, times
    event = parse_nginx_line(line)
    return (event, 1) if event is not None else (None, 0)
