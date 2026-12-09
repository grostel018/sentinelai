"""
envload.py — load secrets from a local .env file into the environment, without hardcoding them.

The OpenRouter API key lives in victim/.env (which is gitignored and never committed):

    OPENROUTER_API_KEY=sk-or-...

Entry points call load_env() at startup. Values already set in the real environment win, so
you can also export the key instead of using a file. The file is read, never written or logged.
"""

import os

HERE = os.path.dirname(os.path.abspath(__file__))


def load_env(path=None):
    path = path or os.path.join(HERE, ".env")
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
    except FileNotFoundError:
        return False
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key.startswith("export "):              # shell style: export KEY=value (audit 2026-12-09)
            key = key[len("export "):].strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]                    # one matching pair of quotes, kept as written inside
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()   # unquoted inline comment
        if key and key not in os.environ:   # real environment takes precedence
            os.environ[key] = value
    return True
