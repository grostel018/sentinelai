"""
sessions.py — turn SSH session recordings into command streams with timing.

Two recording formats come from victim/session_capture/record-shell:
  pty  : util-linux `script` files  <base>.in (keystrokes), <base>.out (terminal output),
         <base>.tm (timing: "I|O <delay> <nbytes>" lines, plus "H ..." header lines)
  exec : <base>.exec.jsonl, one {"t_start","t_end","exit","cmd"} line per `ssh host cmd` channel
Both have <base>.meta.json {"session_id","user","src_ip","src_port","started_epoch","mode"}.

All times in a Session are seconds from the session start. Parsing never raises on bad or
truncated input (VM crashes leave half-written files): complete commands are kept, the rest dropped.
Recording text is attacker-controlled data; nothing here executes or interprets it.
"""

import codecs
import glob
import json
import math
import os
from dataclasses import asdict, dataclass

MAX_DELAY = 86400.0          # one timing step longer than a day is a corrupt .tm line, not a pause

# Who is at the keyboard. This order is used everywhere (labels, model outputs, belief vectors).
CLASSES = ("owner", "script", "human", "ai_agent")


@dataclass(frozen=True)
class Command:
    index: int
    text: str                 # typed text after backspace/escape handling
    t_start: float            # first key of the line (exec: command start)
    t_enter: float            # Enter pressed (exec: same as t_start)
    output_end: float | None  # last output before the next command started (exec: command end)
    keystrokes: int           # keys in the line, Enter included (exec: 0)
    backspaces: int


@dataclass(frozen=True)
class Session:
    session_id: str
    user: str
    src_ip: str
    src_port: int
    started_epoch: float
    mode: str                 # "pty" | "exec"
    commands: tuple
    label: str | None = None  # one of operator_features CLASSES, or None


def _session(meta, mode, commands):
    return Session(session_id=str(meta.get("session_id", "")), user=str(meta.get("user", "")),
                   src_ip=str(meta.get("src_ip", "")), src_port=int(meta.get("src_port", 0) or 0),
                   started_epoch=float(meta.get("started_epoch", 0.0) or 0.0), mode=mode,
                   commands=tuple(commands), label=meta.get("label"))


def _strip_script_header(data):
    """`script` writes a 'Script started on ...' line before the recorded bytes."""
    if data.startswith(b"Script started"):
        nl = data.find(b"\n")
        return b"" if nl < 0 else data[nl + 1:]
    return data


def _timing_events(timing_text):
    """Yield (kind, delay, nbytes) for I/O lines; stop at the first damaged I/O line."""
    for line in timing_text.splitlines():
        parts = line.split()
        if len(parts) != 3 or parts[0] not in ("I", "O"):
            continue                      # H (header) and S (signal) lines, blanks, junk
        try:
            delay, nbytes = float(parts[1]), int(parts[2])
        except ValueError:
            return
        if not math.isfinite(delay) or delay < 0 or delay > MAX_DELAY or nbytes < 0:
            return                        # corrupt timing: keep what came before, never NaN/inf times
        yield parts[0], delay, nbytes


class _LineEditor:
    """Rebuilds typed command lines from raw keystrokes, the way a shell line editor would."""

    def __init__(self):
        self.commands = []
        self._reset()
        self.esc = 0                      # 0 none, 1 after ESC, 2 inside CSI, 3 one char after ESC O

    def _reset(self):
        self.buf, self.start, self.keys, self.backspaces = [], None, 0, 0

    def key(self, ch, t):
        if self.start is None and ch not in "\r\n":
            self.start = t
        self.keys += 1
        if self.esc == 1:
            self.esc = 2 if ch == "[" else 3 if ch == "O" else 0
            return
        if self.esc == 2:
            if "@" <= ch <= "~":
                self.esc = 0
            return
        if self.esc == 3:
            self.esc = 0
            return
        if ch == "\x1b":
            self.esc = 1
        elif ch in "\x7f\x08":
            if self.buf:
                self.buf.pop()
            self.backspaces += 1
        elif ch in "\x03\x15":            # Ctrl-C cancels the line, Ctrl-U clears it
            self._reset()
        elif ch in "\r\n":
            text = "".join(self.buf).strip()
            if text:
                self.commands.append({"index": len(self.commands), "text": text, "t_start": self.start,
                                      "t_enter": t, "output_end": None, "keystrokes": self.keys,
                                      "backspaces": self.backspaces})
            self._reset()
        elif ch >= " ":                   # printable; other control keys (Tab, Ctrl-D, ...) add nothing
            self.buf.append(ch)

    def output(self, t):
        # Output that arrives before the next line is started belongs to the last command
        # (echo of keys typed for the next line is ignored).
        if self.commands and self.start is None:
            self.commands[-1]["output_end"] = t


def parse_pty(meta, in_bytes, out_bytes, timing_text):
    """Parse a `script` recording (input bytes, output bytes, timing text) into a Session."""
    stream = _strip_script_header(in_bytes or b"")
    pos, t = 0, 0.0
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    editor = _LineEditor()
    for kind, delay, nbytes in _timing_events(timing_text or ""):
        t += delay
        if kind == "O":
            editor.output(t)
            continue
        chunk = stream[pos:pos + nbytes]
        pos += len(chunk)
        for ch in decoder.decode(chunk):
            editor.key(ch, t)
        if len(chunk) < nbytes:           # input file ends early: recording was cut off
            break
    return _session(meta, "pty", [Command(**c) for c in editor.commands])


def parse_exec(meta, jsonl_lines):
    """Parse the exec-channel log of one SSH connection into a Session."""
    t0 = float(meta.get("started_epoch", 0.0) or 0.0)
    rows = []
    for line in jsonl_lines:
        try:
            rec = json.loads(line)
            start, text = float(rec["t_start"]) - t0, str(rec["cmd"])
            end = float(rec["t_end"]) - t0 if rec.get("t_end") is not None else None
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        if not math.isfinite(start) or (end is not None and not math.isfinite(end)):
            continue
        rows.append((start, text, end))
    # lines are appended when a command ENDS, so overlapping channels arrive out of start order
    rows.sort(key=lambda r: r[0])
    commands = [Command(index=i, text=text, t_start=start, t_enter=start, output_end=end, keystrokes=0, backspaces=0)
                for i, (start, text, end) in enumerate(rows)]
    return _session(meta, "exec", commands)


def _read(path, mode="rb"):
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8", "errors": "replace"})) as f:
        return f.read()


def load_dir(path):
    """Every readable session in a recording directory, oldest first. Broken sessions are skipped."""
    sessions = []
    for meta_path in sorted(glob.glob(os.path.join(path, "*.meta.json"))):
        base = meta_path[: -len(".meta.json")]
        try:
            meta = json.loads(_read(meta_path, "r"))
            if meta.get("mode") == "exec":
                sessions.append(parse_exec(meta, _read(base + ".exec.jsonl", "r").splitlines()))
            else:
                sessions.append(parse_pty(meta, _read(base + ".in"), _read(base + ".out"), _read(base + ".tm", "r")))
        except (OSError, ValueError, TypeError, AttributeError):
            continue
    return sorted(sessions, key=lambda s: s.started_epoch)


def save_fixture(session, path):
    """Write a parsed session as JSON (the replay fixtures under victim/logs/sessions/)."""
    data = asdict(session)
    with open(path, "w", encoding="utf-8", newline="\n") as f:     # same bytes on Windows and the victim
        json.dump(data, f, indent=1, ensure_ascii=False)
        f.write("\n")


def load_fixture(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    data["commands"] = tuple(Command(**c) for c in data["commands"])
    return Session(**data)
