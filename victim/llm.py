"""
llm.py — one small client for text generation, with three backends and a clean failure mode.

  backend "ollama"      local model via Ollama (default; works offline)
  backend "openrouter"  a hosted model over the OpenRouter API (better/faster for the demo)
  backend "omniroute"   a local OmniRoute gateway (OpenAI-compatible, auto-fallback across free
                        providers; omniroute_model may be a combo name or a provider/model id)

A `chain` config lists backends to try in order (e.g. ["openrouter", "omniroute", "ollama"]);
the first that answers wins and names the source. Without a chain, `backend` is tried and, unless
fallback_to_ollama is false, "ollama" is tried after it. The OpenRouter key is read from the
OPENROUTER_API_KEY environment variable only; the (optional) OmniRoute key from OMNIROUTE_API_KEY.
Keys are never written to the repo or passed in config files. Any failure (no key, network down,
bad or empty response) raises LLMUnavailable, so every caller can fall back to a cache or template.
"""

import json
import os
import socket
import time
import urllib.parse
import urllib.request

DEFAULTS = {
    "backend": "ollama",
    "ollama_host": "http://localhost:11434",
    "ollama_model": "qwen2.5-coder:7b",
    "openrouter_url": "https://openrouter.ai/api/v1/chat/completions",
    "openrouter_model": "google/gemma-4-26b-a4b-it:free",
    "omniroute_url": "http://127.0.0.1:20128/v1/chat/completions",
    "omniroute_model": "cloudflare-ai/@cf/meta/llama-3.3-70b-instruct-fp8-fast",
    "timeout_seconds": 20,
    "temperature": 0.0,
    "max_tokens": 400,
}


class LLMUnavailable(Exception):
    pass


def _post(url, body, headers, timeout):
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


def _nonempty(text, who):
    """A backend that returns blank text counts as unavailable, so the chain moves on."""
    if not (text or "").strip():
        raise LLMUnavailable(f"{who}: empty response")
    return text


def _ollama(prompt, cfg, fmt, model):
    body = {"model": model, "prompt": prompt, "stream": False,
            "options": {"temperature": cfg["temperature"], "num_predict": cfg["max_tokens"]}}
    if fmt:
        body["format"] = fmt
    try:
        out = _post(cfg["ollama_host"].rstrip("/") + "/api/generate", body, {}, cfg["timeout_seconds"])
        text = out["response"]
    except Exception as e:
        raise LLMUnavailable(f"ollama: {e}")
    return _nonempty(text, "ollama")


def _openai_chat(url, model, key, prompt, cfg, fmt):
    """One OpenAI-compatible /v1/chat/completions call (OpenRouter and OmniRoute share the shape)."""
    body = {"model": model, "temperature": cfg["temperature"],
            "max_tokens": cfg["max_tokens"], "messages": [{"role": "user", "content": prompt}]}
    if fmt:
        body["response_format"] = {"type": "json_object"}
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    out = _post(url, body, headers, cfg["timeout_seconds"])
    return out["choices"][0]["message"]["content"]


def _openrouter(prompt, cfg, fmt, model):
    key = os.environ.get("OPENROUTER_API_KEY")
    if not key:
        raise LLMUnavailable("OPENROUTER_API_KEY not set")
    try:
        text = _openai_chat(cfg["openrouter_url"], model, key, prompt, cfg, fmt)
    except Exception as e:
        raise LLMUnavailable(f"openrouter: {e}")
    return _nonempty(text, "openrouter")


def _omniroute(prompt, cfg, fmt, model):
    key = os.environ.get("OMNIROUTE_API_KEY")   # optional: a loopback gateway usually needs no key
    try:
        text = _openai_chat(cfg["omniroute_url"], model, key, prompt, cfg, fmt)
    except Exception as e:
        raise LLMUnavailable(f"omniroute: {e}")
    return _nonempty(text, "omniroute")


_BACKENDS = {"ollama": _ollama, "openrouter": _openrouter, "omniroute": _omniroute}

# ---- skipping servers that are not running ----
# On Windows a connect to a loopback port nobody listens on is not refused at once: the stack retries for
# about 2 s. With OmniRoute and Ollama both off, the demo chain lost ~8 s before the template answered.
# So before calling a backend we probe its port briefly, and a server that is down is remembered for
# DOWN_SECONDS so every question does not pay for it again. Only "nothing is listening" marks a server
# down; an empty or bad answer from one model does not (the next model on the same gateway may work).

DOWN_SECONDS = 30
PROBE_LOCAL, PROBE_REMOTE = 0.3, 1.5     # loopback answers in microseconds; a remote host gets longer
_down = {}                               # "host:port" -> time it may be tried again
_now = time.monotonic


def _with_scheme(url):
    """'100.64.0.5:11434' (how a host is often written in SKYNET_OLLAMA_HOST) -> 'http://100.64.0.5:11434'. Without
    a scheme urlsplit finds no host, so the backend was always 'down' (audit 2026-12-09)."""
    url = (url or "").strip()
    return url if "://" in url else "http://" + url


def _url_of(name, cfg):
    return {"ollama": cfg["ollama_host"], "openrouter": cfg["openrouter_url"],
            "omniroute": cfg["omniroute_url"]}[name]


def _host_port(url):
    u = urllib.parse.urlsplit(url)
    return u.hostname or "", u.port or (443 if u.scheme == "https" else 80)


def _reachable(url, timeout):
    """True if something accepts a TCP connection at url's host and port within timeout."""
    try:
        with socket.create_connection(_host_port(url), timeout=timeout):
            return True
    except OSError:
        return False


def _key(url):
    return "%s:%d" % _host_port(url)


def is_down(url):
    return _down.get(_key(url), 0) > _now()


def reset_down():
    _down.clear()


def _check_up(name, cfg):
    """Raise LLMUnavailable at once if the backend's server is known down or does not accept a connection."""
    if name == "openrouter" and not os.environ.get("OPENROUTER_API_KEY"):
        return                                   # fails instantly on the missing key anyway
    url = _url_of(name, cfg)
    try:
        _host_port(url)
    except ValueError as e:        # bad port in the config: this backend is unusable, the next one may work
        raise LLMUnavailable(f"{name}: bad URL {url!r} ({e})")
    if is_down(url):
        raise LLMUnavailable(f"{name}: down (skipped, retried after a {DOWN_SECONDS}s cool-down)")
    host, _ = _host_port(url)
    local = host in ("localhost", "127.0.0.1", "::1")
    if not _reachable(url, PROBE_LOCAL if local else PROBE_REMOTE):
        _down[_key(url)] = _now() + DOWN_SECONDS
        raise LLMUnavailable(f"{name}: nothing answering at {_key(url)}")


def _steps(cfg):
    """Resolve the chain to a list of (backend_name, model) steps.

    A chain entry is either a backend name (uses cfg[f"{name}_model"]) or a dict
    {"backend": name, "model": ...} whose model overrides that one step — so the same
    backend can appear more than once with different models, for a deeper fallback range.
    Without a chain, [backend] is used, plus "ollama" unless fallback_to_ollama is false.
    """
    if cfg.get("chain"):
        entries = cfg["chain"]
    else:
        names = [cfg["backend"]]
        if cfg["backend"] != "ollama" and cfg.get("fallback_to_ollama", True):
            names.append("ollama")
        entries = names
    steps = []
    for entry in entries:
        name = entry.get("backend") if isinstance(entry, dict) else entry
        if name not in _BACKENDS:
            continue
        model = entry.get("model") if isinstance(entry, dict) else None
        steps.append((name, model or cfg[f"{name}_model"]))
    return steps


def generate_with_source(prompt, config=None, fmt=None):
    """Return (text, backend) for the first step in the chain that answers, or raise LLMUnavailable.

    The chain is config["chain"] if set (steps tried in order; see _steps for entry forms), else
    [backend] plus "ollama" unless fallback_to_ollama is false. The caller only sees LLMUnavailable
    when every step in the chain is down, and then uses its cache/template.
    """
    cfg = {**DEFAULTS, **(config or {})}
    cfg["ollama_host"] = _with_scheme(cfg["ollama_host"])
    last = None
    for name, model in _steps(cfg):
        try:
            _check_up(name, cfg)
            return _BACKENDS[name](prompt, cfg, fmt, model), name
        except LLMUnavailable as e:
            last = e
    raise last or LLMUnavailable("no backend configured")


def generate(prompt, config=None, fmt=None):
    """Return model text for the prompt, or raise LLMUnavailable. fmt requests JSON output."""
    return generate_with_source(prompt, config, fmt)[0]


def available(config=None):
    cfg = {**DEFAULTS, **(config or {})}
    if cfg["backend"] == "openrouter":
        return bool(os.environ.get("OPENROUTER_API_KEY"))
    return True   # local ollama is assumed reachable; generate() will fall back if not
