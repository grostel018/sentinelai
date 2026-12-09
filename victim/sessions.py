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
import re
from dataclasses import asdict, dataclass

HISTORY = "[history]"        # text of a line recalled from shell history (its real text is not recorded)
ALT_SCREEN_ON, ALT_SCREEN_OFF = "\x1b[?1049h", "\x1b[?1049l"     # full-screen programs: vim, less, top
PASSWORD_PROMPT = re.compile(r"(?i)(password|passphrase)[^\n]{0,40}:[ \t]*$")
MAX_DELAY = 86400.0         # one timing step longer than a day is a corrupt .tm line, not a pause

# Who is at the keyboard. This order is used everywhere (labels, model outputs, belief vectors).
CLASSES = ("script", "human", "ai_agent")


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
    label: str | None = None  # one of CLASSES, or None


def _session(meta, mode, commands):
    return Session(session_id=str(meta.get("session_id", "")), user=str(meta.get("user", "")),
                   src_ip=str(meta.get("src_ip", "")), src_port=int(meta.get("src_port", 0) or 0),
                   started_epoch=float(meta.get("started_epoch", 0.0) or 0.0), mode=mode,
                   commands=tuple(commands),
                   # meta.json is written by the recorded user: only a known class is kept (a dict here made
                   # store_session raise and stopped the follower's whole poll; audit 2026-12-09)
                   label=meta.get("label") if meta.get("label") in CLASSES else None)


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
        self.esc, self.seq = 0, ""        # esc: 0 none, 1 after ESC, 2 inside CSI, 3 one char after ESC O
        self.fullscreen = False           # vim/less/top on the alternate screen: keys are not shell input
        self.tail = ""                    # last output text, to spot prompts and split escape sequences

    def _reset(self):
        self.buf, self.cur, self.start, self.keys, self.backspaces = [], 0, None, 0, 0
        self.recalled = self.searching = self.secret = False

    def _recall(self):
        # Up/Down/Ctrl-P/N/Ctrl-R put a history entry on the line; the recording never shows its text
        self.buf, self.cur, self.recalled = [], 0, True

    def _move(self, final, param=""):
        n = len(self.buf)
        if final in "AB":
            self._recall()
        elif final == "C":
            self.cur = min(n, self.cur + 1)
        elif final == "D":
            self.cur = max(0, self.cur - 1)
        elif final == "H" or (final == "~" and param in ("1", "7")):
            self.cur = 0
        elif final == "F" or (final == "~" and param in ("4", "8")):
            self.cur = n
        elif final == "~" and param == "3" and self.cur < n:          # Delete key
            self.buf.pop(self.cur)

    def key(self, ch, t):
        if self.fullscreen:
            return
        if self.esc == 1:                 # the char after ESC: CSI, SS3 or Alt+key
            self.esc, self.seq = (2, "") if ch == "[" else (3, "") if ch == "O" else (0, "")
            return
        if self.esc == 2:
            if "@" <= ch <= "~":
                self.esc = 0
                self._move(ch, self.seq)
            else:
                self.seq += ch
            return
        if self.esc == 3:
            self.esc = 0
            self._move(ch)
            return
        if self.start is None and ch not in "\r\n":
            self.start = t
        self.keys += 1                    # one key per keypress: an escape sequence counts once
        if ch == "\x1b":
            self.esc = 1
        elif ch in "\x7f\x08":
            if self.cur:
                self.cur -= 1
                self.buf.pop(self.cur)
            self.backspaces += 1
        elif ch == "\x03":                # Ctrl-C cancels the line
            self._reset()
        elif ch == "\x15":                # Ctrl-U kills to the start of the line
            del self.buf[:self.cur]
            self.cur = 0
        elif ch == "\x0b":                # Ctrl-K kills to the end
            del self.buf[self.cur:]
        elif ch == "\x17":                # Ctrl-W kills the word before the cursor
            i = self.cur
            while i and self.buf[i - 1] == " ":
                i -= 1
            while i and self.buf[i - 1] != " ":
                i -= 1
            del self.buf[i:self.cur]
            self.cur = i
        elif ch == "\x01":
            self.cur = 0
        elif ch == "\x05":
            self.cur = len(self.buf)
        elif ch == "\x02":
            self.cur = max(0, self.cur - 1)
        elif ch == "\x06":
            self.cur = min(len(self.buf), self.cur + 1)
        elif ch in "\x10\x0e":            # Ctrl-P / Ctrl-N
            self._recall()
        elif ch == "\x12":                # Ctrl-R: typed chars are a search query, Enter runs the match
            self._recall()
            self.searching = True
        elif ch in "\r\n":
            text = "".join(self.buf).strip()
            if self.recalled:
                text = HISTORY + (" " + text if text else "")
            if text and not self.secret:
                self.commands.append({"index": len(self.commands), "text": text, "t_start": self.start,
                                      "t_enter": t, "output_end": None, "keystrokes": self.keys,
                                      "backspaces": self.backspaces})
            self._reset()
        elif ch >= " " and not self.searching:   # printable; Tab, Ctrl-D, ... add nothing
            self.buf.insert(self.cur, ch)
            self.cur += 1

    def output(self, t, text=""):
        self.tail = (self.tail + text)[-200:]
        on, off = self.tail.rfind(ALT_SCREEN_ON), self.tail.rfind(ALT_SCREEN_OFF)
        if on > off and not self.fullscreen:
            self.fullscreen = True
        elif off > on and self.fullscreen:
            self.fullscreen = False
            self._reset()                 # keys typed inside the program never form a shell line
        # only a prompt on the LAST output line (the cursor is still on it) hides the next typed line
        if self.start is None and PASSWORD_PROMPT.search(self.tail.rsplit("\n", 1)[-1]):
            self.secret = True            # the next line is a password, not a command
        # Output that arrives before the next line is started belongs to the last command
        # (echo of keys typed for the next line is ignored).
        if self.commands and self.start is None:
            self.commands[-1]["output_end"] = t


def parse_pty(meta, in_bytes, out_bytes, timing_text):
    """Parse a `script` recording (input bytes, output bytes, timing text) into a Session."""
    stream = _strip_script_header(in_bytes or b"")
    out_stream = _strip_script_header(out_bytes or b"")
    pos, out_pos, t = 0, 0, 0.0
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    out_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    editor = _LineEditor()
    for kind, delay, nbytes in _timing_events(timing_text or ""):
        t += delay
        if kind == "O":
            out_chunk = out_stream[out_pos:out_pos + nbytes]
            out_pos += len(out_chunk)
            editor.output(t, out_decoder.decode(out_chunk))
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
    # record-shell writes a start line (t_end null) before a command and a full line after it, so a
    # command killed by a disconnect still shows up. Merge each pair; old logs only have full lines.
    merged = {}
    for start, text, end in rows:
        key = (start, text)
        if key not in merged or merged[key] is None:
            merged[key] = end
    rows = [(start, text, end) for (start, text), end in merged.items()]
    # full lines are appended when a command ENDS, so overlapping channels arrive out of start order
    rows.sort(key=lambda r: r[0])
    commands = [Command(index=i, text=text, t_start=start, t_enter=start, output_end=end, keystrokes=0, backspaces=0)
                for i, (start, text, end) in enumerate(rows)]
    return _session(meta, "exec", commands)


def _read(path, mode="rb"):
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8", "errors": "replace"})) as f:
        return f.read()


def load_dir(path):
    """Every readable session in a recording directory, oldest first. Broken sessions are skipped."""
    sessions = [load_recording(m) for m in sorted(glob.glob(os.path.join(path, "*.meta.json")))]
    return sorted((x for x in sessions if x is not None), key=lambda s: s.started_epoch)


RECORDING_PARTS = (".meta.json", ".exec.jsonl", ".in", ".out", ".tm")


def load_recording(meta_path):
    """One recording (<base>.meta.json + its data files) -> Session, or None if it cannot be read."""
    base = meta_path[: -len(".meta.json")]
    try:
        meta = json.loads(_read(meta_path, "r"))
        if meta.get("mode") == "exec":
            return parse_exec(meta, _read(base + ".exec.jsonl", "r").splitlines())
        return parse_pty(meta, _read(base + ".in"), _read(base + ".out"), _read(base + ".tm", "r"))
    except (OSError, ValueError, TypeError, AttributeError):
        return None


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
