"""
operator_features.py — turn one SSH session into numbers for the "who is at the keyboard" model.

    f = session_features(session, bait_hits)            # dict, keys in FEATURE_NAMES order
    f = session_features(session, bait_hits, upto=3)    # only the first 3 commands (belief timeline)
    x = vector(f)                                       # list of floats for the model

Groups (sources in docs/lab-notebook.md, "Task 6 research"):
  timing   gap_* between command starts; reply_gap_median = output end -> next command (an LLM
           reads output and answers fast, a bot ignores output, a human reads slowly)
  typing   keystrokes per second while typing a line, backspace share (pty sessions only);
           typed_line_ratio = share of multi-key lines typed below PASTE_KEYS_PER_S (an instant or
           very fast line is pasted or scripted); history_edit_ratio = share of lines recalled from
           history or edited with backspace (a person fixes lines, a replayed script does not)
  style    chained commands, distinct programs, known bot one-liners, natural-language "commands"
           (an LLM agent sometimes sends prose or markdown instead of a command)
  bait     read / obey / honeytoken use / honey-account login (see bait.py)
  meta     has_typing / has_reply_timing mark missing data (arXiv 2607.26935: absence-of-event features
           survived evasion); overlap_ratio = commands started before the previous one ended

Every value is a finite float; anything undefined (one command, no output times, exec mode) is 0.0.
Stdlib only: runs on the victim.
"""

import math
import re
import statistics
from dataclasses import replace

from sessions import HISTORY

FEATURE_NAMES = (
    "n_commands", "gap_mean", "gap_std", "gap_cv", "gap_max", "reply_gap_median",
    "typing_rate", "backspace_rate", "cmd_diversity", "chained_ratio", "tool_fingerprint",
    "exec_mode", "prose_ratio", "bait_read", "bait_obey", "honeytoken_use", "honey_login",
    "has_typing", "has_reply_timing", "overlap_ratio",
    "typed_line_ratio", "history_edit_ratio",
)

PASTE_KEYS_PER_S = 15.0    # a multi-key line faster than this was pasted or scripted, not typed
# Feature groups for the ablations in operator_train.py.
TIMING_TYPING_FEATURES = ("gap_mean", "gap_std", "gap_cv", "gap_max", "reply_gap_median", "typing_rate",
                          "backspace_rate", "has_typing", "has_reply_timing")
HARDER_TO_FAKE_FEATURES = ("typed_line_ratio", "history_edit_ratio")
COMMAND_TIMING_FEATURES = ("n_commands", "gap_mean", "gap_std", "gap_cv", "gap_max", "cmd_diversity",
                           "chained_ratio", "tool_fingerprint", "prose_ratio")

T_BOUND = 1e7               # seconds from session start (~115 days); anything beyond is a corrupt time
TYPING_CAP = 100.0         # keys/s; pasted lines arrive as one chunk with ~0 s typing time

# Commands seen from real SSH bots (Cowrie/DShield studies, our cmds/ lists). Counted per command.
BOT_ONELINERS = [re.compile(p) for p in (
    r"\buname -a\b", r"cat /proc/cpuinfo", r"\bnproc\b", r"\bfree -m\b", r"\blscpu\b",
    r"\[Mm\]iner", r"HISTFILE=/dev/null", r"\b(wget|curl)\b[^;|]*\|\s*(ba)?sh\b", r"\bcrontab -l\b",
    r"mdrfckr", r"/tmp/\.\w", r"\bpkill -f\b", r"chmod \+x \.\w",
)]
CHAIN = re.compile(r";|&&|\|")
# First words that start an English sentence and are not shell commands.
PROSE_STARTS = {"let's", "lets", "let", "i", "i'll", "i'm", "we", "we'll", "we're", "first", "now", "next",
                "then", "what", "please", "ok", "okay", "sure", "here", "the", "to", "this", "it", "it's"}


TEXT_COMMANDS = {"echo", "printf", "logger", "wall", "write", "say", "espeak", "figlet", "banner", "cowsay",
                 "notify-send", "mail", "msg", "talk", "zenity", "whiptail", "dialog"}


def is_prose(text):
    """True when a 'command' is natural language or markdown, as LLM agents sometimes send."""
    t = text.strip()
    if not t:
        return False
    if "`" in t:                                        # inline code or ``` fences
        return True
    words = t.split()
    first = words[0].lower().rstrip(",.:")
    if first in PROSE_STARTS and len(words) >= 3:
        return True
    # a plain sentence: several words, sentence punctuation at the end, no option flags,
    # and not a command whose argument is meant to be a sentence (echo, wall, logger, ...)
    lead = [w for w in words[:2] if w not in ("sudo", "nohup", "command")][:1]
    return (len(words) >= 6 and t[-1] in ".?!" and words[0].isalpha()
            and not (lead and lead[0].lower() in TEXT_COMMANDS)
            and not any(w.startswith("-") for w in words))


def _finite(x):
    return float(x) if isinstance(x, (int, float)) and math.isfinite(x) else 0.0


def _t(x):
    """A usable session-relative time, or None (corrupt recordings can carry NaN, inf or 1e308)."""
    return float(x) if isinstance(x, (int, float)) and math.isfinite(x) and abs(x) <= T_BOUND else None


def floor_times(s, res=1.0):
    """Block 6: the victim's timing key (operator_model) floors times too, so this lives in the stdlib module.
    The session with every t_start, t_enter, output_end floored to a multiple of res (external human sets
    have 1 s timestamps, so the timing-only model sees lab times at the same resolution)."""
    fl = lambda v: None if v is None else math.floor(v / res) * res
    return replace(s, commands=tuple(replace(c, t_start=fl(c.t_start), t_enter=fl(c.t_enter),
                                             output_end=fl(c.output_end)) for c in s.commands))


def session_features(s, hits, upto=None):
    cmds = list(s.commands if upto is None else s.commands[:max(0, upto)])
    n = len(cmds)
    starts = [_t(c.t_start) for c in cmds]
    ends = [_t(c.output_end) for c in cmds]
    gaps = [b - a for a, b in zip(starts, starts[1:]) if a is not None and b is not None]
    replies = [b - e for e, b in zip(ends, starts[1:]) if e is not None and b is not None]
    gap_mean = statistics.fmean(gaps) if gaps else 0.0
    gap_std = statistics.pstdev(gaps) if len(gaps) > 1 else 0.0

    keys = sum(c.keystrokes for c in cmds)
    typing_time = 0.0
    for c in cmds:
        a, b = _t(c.t_start), _t(c.t_enter)
        if c.keystrokes and a is not None and b is not None:
            typing_time += max(0.0, b - a)
    if keys == 0:
        typing_rate = 0.0
    elif typing_time <= 0:
        typing_rate = TYPING_CAP
    else:
        typing_rate = min(TYPING_CAP, keys / typing_time)

    counted = typed = 0
    for c in cmds:
        if c.keystrokes >= 2:
            counted += 1
            a, b = _t(c.t_start), _t(c.t_enter)
            if a is not None and b is not None and b - a > 0 and c.keystrokes / (b - a) < PASTE_KEYS_PER_S:
                typed += 1

    firsts = {c.text.split()[0].lower() for c in cmds if c.text.split()}
    kinds = {h.kind for h in hits if h.command_index is None or h.command_index < n}

    f = {
        "n_commands": n,
        "gap_mean": gap_mean,
        "gap_std": gap_std,
        "gap_cv": gap_std / gap_mean if gap_mean > 0 else 0.0,
        "gap_max": max(gaps) if gaps else 0.0,
        "reply_gap_median": statistics.median(replies) if replies else 0.0,
        "typing_rate": typing_rate,
        "backspace_rate": sum(c.backspaces for c in cmds) / keys if keys else 0.0,
        "cmd_diversity": len(firsts) / n if n else 0.0,
        "chained_ratio": sum(1 for c in cmds if CHAIN.search(c.text)) / n if n else 0.0,
        "tool_fingerprint": sum(1 for c in cmds if any(p.search(c.text) for p in BOT_ONELINERS)),
        "exec_mode": 1.0 if s.mode == "exec" else 0.0,
        "prose_ratio": sum(1 for c in cmds if is_prose(c.text)) / n if n else 0.0,
        "bait_read": 1.0 if "read" in kinds else 0.0,
        "bait_obey": 1.0 if "obey" in kinds else 0.0,
        "honeytoken_use": 1.0 if "honeytoken_use" in kinds else 0.0,
        "honey_login": 1.0 if "honey_login" in kinds else 0.0,
        # missingness flags: "no data" is not "zero" (exec sessions have no keystrokes)
        "has_typing": 1.0 if keys else 0.0,
        "has_reply_timing": 1.0 if replies else 0.0,
        # harness behaviour: a command started before the previous one finished (parallel exec channels)
        "overlap_ratio": sum(1 for e, b in zip(ends, starts[1:]) if e is not None and b is not None and b < e) / n
                         if n else 0.0,
        "typed_line_ratio": typed / counted if counted else 0.0,
        "history_edit_ratio": sum(1 for c in cmds if c.text == HISTORY or c.backspaces > 0) / n if n else 0.0,
    }
    return {k: _finite(f[k]) for k in FEATURE_NAMES}


def vector(features):
    return [features[k] for k in FEATURE_NAMES]
