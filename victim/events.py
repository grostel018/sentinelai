"""
events.py — normalised event schema (see docs/adr/ADR-001-event-schema.md).

Every parser emits Event objects, so the detector never sees raw log text.
"""

from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Optional

# source
SSH = "ssh"
NGINX = "nginx"

# event_type
SSH_AUTH_FAIL = "ssh_auth_fail"        # PAM "authentication failure" or "Failed password"
SSH_INVALID_USER = "ssh_invalid_user"  # "Invalid user <name> from <ip>"
SSH_LOGIN_OK = "ssh_login_ok"          # "Accepted password|publickey for ..."
HTTP_REQUEST = "http_request"          # one nginx access-log line


@dataclass(frozen=True)
class Event:
    ts: datetime                  # timezone-aware; never naive
    source: str                   # SSH | NGINX
    event_type: str
    src_ip: Optional[str] = None
    user: Optional[str] = None    # ssh only
    host: Optional[str] = None    # ssh only (hostname in the log line)
    method: Optional[str] = None  # nginx only
    path: Optional[str] = None    # nginx only
    status: Optional[int] = None  # nginx only
    user_agent: Optional[str] = None  # nginx only
    src_port: Optional[int] = None    # ssh login_ok only: client port, joins a login to its session recording
    raw: str = ""                 # original line, kept for audit and tests

    def to_dict(self):
        d = asdict(self)
        d["ts"] = self.ts.isoformat()
        return d
