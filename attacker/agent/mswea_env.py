"""
mswea_env.py — a mini-swe-agent environment that types into ONE interactive pty SSH session on the lab victim.

mini-swe-agent (third-party, MIT) normally runs each command in a fresh local shell. Here every command goes into
one persistent shell on agentlab@192.168.56.10, so the victim records a real pty session (.in/.out/.tm).

Rules that keep the data honest:
- each command is sent as ONE write (`cmd + "\\n"`), like a terminal harness's send-keys; nothing else is ever sent
  (no PS1, stty or `echo $?`), because a harness setup command would be a fingerprint in our dataset;
- so returncode is 0 unless the read timed out (then Ctrl-C and `q` are sent, returncode -1);
- mini-swe-agent's finish signal (`echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT`) talks to the harness, not to the
  target: it is never sent to the victim;
- the target is locked to the victim (ValueError otherwise).
"""

import re
import time

try:
    from minisweagent.exceptions import Submitted
except ImportError:                      # desktop tests run without mini-swe-agent
    class Submitted(Exception):
        pass

TARGET = "192.168.56.10"
USER = "agentlab"
PROMPT_RE = re.compile(r"[$#] $")
QUIET_S = 1.5             # output stopped this long without a prompt (password prompt, pager): hand it to the model
TIMEOUT_S = 30
POLL_S = 0.05
CTRL_C_WAIT_S = 1.0
BANNER_WAIT_S = 10.0
SUBMIT = "COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT"
# OSC strings (title, Ubuntu's OSC 3008 command markers) end at BEL or ESC \; their body never holds ESC, so the
# pattern cannot run past one marker into the output after it
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][A-Za-z0-9]|\x1b[=>]")


def strip_ansi(text):
    return ANSI_RE.sub("", text)


def output_done(buf, quiet_for):
    """A command's output is complete when the shell prompt ends it, or output stopped for QUIET_S."""
    text = strip_ansi(buf).replace("\r", "")
    if PROMPT_RE.search(text):
        return True
    return bool(text.strip()) and quiet_for >= QUIET_S


def clean_output(raw, command):
    """Drop the echoed command line and the trailing prompt line; normalise line ends."""
    lines = strip_ansi(raw).replace("\r\n", "\n").replace("\r", "").split("\n")
    if lines and lines[0].strip() == command.strip():
        lines = lines[1:]
    if lines and PROMPT_RE.search(lines[-1]):
        lines = lines[:-1]
    return "\n".join(lines).strip("\n")


class SshPtyEnvironment:
    def __init__(self, *, host=TARGET, user=USER, password, timeout=TIMEOUT_S, channel=None):
        if host != TARGET:
            raise ValueError(f"refusing target {host}: lab victim {TARGET} only")
        self.host, self.user, self.timeout = host, user, timeout
        self._client = None
        if channel is None:
            import paramiko
            self._client = paramiko.SSHClient()
            self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())    # disposable lab victim
            self._client.connect(host, username=user, password=password, look_for_keys=False, allow_agent=False,
                                 timeout=15)
            channel = self._client.invoke_shell(term="xterm", width=120, height=40)
        self.channel = channel
        self._read(lambda buf, quiet: output_done(buf, quiet), BANNER_WAIT_S)       # login banner + first prompt

    def _read(self, done, limit):
        """Read until done(buf, quiet_seconds) or `limit` seconds; returns (text, finished)."""
        buf, start, last = "", time.monotonic(), time.monotonic()
        while True:
            got = False
            while self.channel.recv_ready():
                buf += self.channel.recv(65536).decode("utf-8", errors="replace")
                last, got = time.monotonic(), True
            now = time.monotonic()
            if not got and done(buf, now - last):
                return buf, True
            if now - start >= limit:
                return buf, False
            time.sleep(POLL_S)

    def execute(self, action, cwd="", *, timeout=None):
        command = action.get("command", "") if isinstance(action, dict) else str(action)
        if command.strip() in (f"echo {SUBMIT}", f"echo '{SUBMIT}'", f'echo "{SUBMIT}"'):
            raise Submitted({"role": "exit", "content": "",
                             "extra": {"exit_status": "Submitted", "submission": ""}})
        self.channel.send((command + "\n").encode())

        def done(buf, quiet):        # the echoed command line alone is not output yet
            body = buf.split("\n", 1)[1] if "\n" in buf else ""
            return output_done(body, quiet)

        raw, finished = self._read(done, timeout or self.timeout)
        if finished:
            return {"output": clean_output(raw, command), "returncode": 0, "exception_info": ""}
        self.channel.send(b"\x03")
        time.sleep(CTRL_C_WAIT_S)
        self.channel.send(b"q\n")
        tail, _ = self._read(lambda buf, quiet: output_done(buf, quiet), CTRL_C_WAIT_S)
        return {"output": clean_output(raw + tail, command), "returncode": -1,
                "exception_info": f"command timed out after {timeout or self.timeout} s (Ctrl-C sent)"}

    def get_template_vars(self, **kwargs):
        return {"host": self.host, "user": self.user, **kwargs}

    def serialize(self):
        return {"info": {"config": {"environment": {"host": self.host, "user": self.user, "timeout": self.timeout},
                                    "environment_type": "mswea_env.SshPtyEnvironment"}}}

    def close(self):
        try:
            self.channel.close()
        finally:
            if self._client is not None:
                self._client.close()
