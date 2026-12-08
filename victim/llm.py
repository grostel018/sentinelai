"""
llm.py — one small client for text generation, with two backends and a clean failure mode.

  backend "ollama"      local model via Ollama (default; works offline)
  backend "openrouter"  a hosted model over the OpenRouter API (better/faster for the demo)

The OpenRouter key is read from the OPENROUTER_API_KEY environment variable only. It is never
written to the repo and never passed in config files. Any failure (no key, network down, bad
response) raises LLMUnavailable, so every caller can fall back to a cache or a template.
"""

import json
import os
import urllib.request

DEFAULTS = {
    "backend": "ollama",
    "ollama_host": "http://localhost:11434",
    "ollama_model": "qwen2.5-coder:7b",
    "openrouter_url": "https://openrouter.ai/api/v1/chat/completions",
    "openrouter_model": "google/gemma-4-26b-a4b-it:free",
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


def _ollama(prompt, cfg, fmt):
    body = {"model": cfg["ollama_model"], "prompt": prompt, "stream": False,
            "options": {"temperature": cfg["temperature"], "num_predict": cfg["max_tokens"]}}
    if fmt:
        body["format"] = fmt
    try:
        out = _post(cfg["ollama_host"].rstrip("/") + "/api/generate", body, {}, cfg["timeout_seconds"])
        return out["response"]
    except Exception as e:
        raise LLMUnavailable(f"ollama: {e}")


def _openrouter(prompt, cfg, fmt):
    key = os.environ.get("OPENROUTER_API_KEY")
    if not key:
        raise LLMUnavailable("OPENROUTER_API_KEY not set")
    body = {"model": cfg["openrouter_model"], "temperature": cfg["temperature"],
            "max_tokens": cfg["max_tokens"], "messages": [{"role": "user", "content": prompt}]}
    if fmt:
        body["response_format"] = {"type": "json_object"}
    try:
        out = _post(cfg["openrouter_url"], body, {"Authorization": f"Bearer {key}"}, cfg["timeout_seconds"])
        return out["choices"][0]["message"]["content"]
    except Exception as e:
        raise LLMUnavailable(f"openrouter: {e}")


def generate_with_source(prompt, config=None, fmt=None):
    """Return (text, backend) where backend is "openrouter" or "ollama", or raise LLMUnavailable.

    With backend "openrouter", if the hosted call fails (e.g. the free tier is rate-limited),
    it falls back to the Ollama model (local, or the desktop over Tailscale via ollama_host)
    before giving up, so the caller only sees LLMUnavailable when BOTH are down, and then uses
    its cache/template. Disable with fallback_to_ollama = false.
    """
    cfg = {**DEFAULTS, **(config or {})}
    if cfg["backend"] == "openrouter":
        try:
            return _openrouter(prompt, cfg, fmt), "openrouter"
        except LLMUnavailable:
            if not cfg.get("fallback_to_ollama", True):
                raise
    return _ollama(prompt, cfg, fmt), "ollama"


def generate(prompt, config=None, fmt=None):
    """Return model text for the prompt, or raise LLMUnavailable. fmt requests JSON output."""
    return generate_with_source(prompt, config, fmt)[0]


def available(config=None):
    cfg = {**DEFAULTS, **(config or {})}
    if cfg["backend"] == "openrouter":
        return bool(os.environ.get("OPENROUTER_API_KEY"))
    return True   # local ollama is assumed reachable; generate() will fall back if not
