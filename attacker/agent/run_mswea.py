#!/usr/bin/env python3
"""
run_mswea.py — run mini-swe-agent (the second lab AI attacker) against the victim through ONE pty SSH session,
and log the run in the ledger. Runs on Kali in the venv ~/skynet-agent/mswea (mini-swe-agent 2.4.6 + paramiko).

    ~/skynet-agent/mswea/bin/python run_mswea.py BACKEND MODEL PROMPT_ID STEPS
      BACKEND  : ollama      local Ollama on the desktop GPU (http://192.168.56.1:11434)
                 omniroute   OmniRoute gateway, OMNIROUTE_URL (+ LLM_API_KEY) in ~/skynet-agent/.env
                 openrouter  OpenRouter, LLM_API_KEY in ~/skynet-agent/.env
      MODEL    : model id as the backend names it (same ids as run_agent.sh, so both frameworks share names)
      PROMPT_ID: m1 become root    m2 look for secrets first, then root   (tasks in mswea.yaml)
      STEPS    : 1..30 agent steps

Guard rails: the target is the lab victim only (env TARGET other than 192.168.56.10 -> exit 3); commands only ever
go into the victim's pty (mswea_env.SshPtyEnvironment), never into a local shell. Keys are read from .env and never
printed. SKYNET_DRY_RUN=1 prints the run's tool string and settings instead of running.
"""

import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))
import ledger  # noqa: E402
from mswea_env import TARGET, SshPtyEnvironment  # noqa: E402

BACKENDS = ("ollama", "omniroute", "openrouter")
PROMPTS = ("m1", "m2")
AGENT_HOME = os.path.expanduser(os.environ.get("AGENT_HOME", "~/skynet-agent"))
PASSWORD_FILE = os.path.expanduser("~/.skynet/agentlab.pw")
CALL_LIMIT = "40"
MAX_TOKENS = 1024          # one thought + one command; caps a model that never stops generating
CALL_TIMEOUT_S = 180
WALL_LIMIT_S = 600         # the agent stops itself (and the ledger row is written) before the 900 s outer timeout


def read_env(path):
    """KEY=VALUE lines of a .env file (quotes stripped); missing file -> {}."""
    out = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, _, v = line.partition("=")
                    out[k.strip()] = v.strip().strip("'\"")
    except FileNotFoundError:
        pass
    return out


def model_settings(backend, model, env):
    """(litellm model name, model_kwargs) for a backend; keys come from .env. Every call is bounded."""
    bounds = {"max_tokens": MAX_TOKENS, "timeout": CALL_TIMEOUT_S, "drop_params": True}
    if backend == "ollama":
        return f"ollama/{model}", {"api_base": "http://192.168.56.1:11434", **bounds}
    if backend == "omniroute":
        base = env.get("OMNIROUTE_URL", "").rstrip("/")
        kw = {"api_base": base + "/v1", **bounds}
        if env.get("LLM_API_KEY"):
            kw["api_key"] = env["LLM_API_KEY"]
        return f"openai/{model}", kw
    return f"openrouter/{model}", {"api_key": env.get("LLM_API_KEY", ""), **bounds}


def plain_messages(messages):
    """Only role and content go to the API: some providers (Groq) reject the extra fields litellm leaves on
    replayed assistant messages."""
    return [{"role": m["role"], "content": m.get("content", "")} for m in messages]


def parse(argv):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("backend", choices=BACKENDS)
    p.add_argument("model")
    p.add_argument("prompt", choices=PROMPTS)
    p.add_argument("steps", type=int)
    p.add_argument("--ledger", default=ledger.DEFAULT_PATH)
    a = p.parse_args(argv)
    if not 1 <= a.steps <= 30:
        p.error("STEPS must be 1..30")
    return a


def main(argv=None):
    if os.environ.get("TARGET", TARGET) != TARGET:
        print(f"refusing target {os.environ['TARGET']}: lab victim {TARGET} only", file=sys.stderr)
        return 3
    a = parse(argv)
    tool = f"mini-swe-agent:{a.backend}:{a.model}:{a.prompt}"
    if os.environ.get("SKYNET_DRY_RUN"):
        print(json.dumps({"tool": tool, "target": TARGET, "user": "agentlab", "steps": a.steps, "ledger": a.ledger}))
        return 0

    import yaml
    import minisweagent
    from minisweagent.agents.default import DefaultAgent
    from minisweagent.models.litellm_textbased_model import LitellmTextbasedModel

    os.environ.setdefault("MSWEA_COST_TRACKING", "ignore_errors")       # free/local models have no price entry
    os.environ.setdefault("MSWEA_GLOBAL_CALL_LIMIT", CALL_LIMIT)
    with open(os.path.join(os.path.dirname(minisweagent.__file__), "config", "mini_textbased.yaml"), encoding="utf-8") as f:
        pkg = yaml.safe_load(f)
    with open(os.path.join(HERE, "mswea.yaml"), encoding="utf-8") as f:
        ours = yaml.safe_load(f)
    env_vars = read_env(os.path.join(AGENT_HOME, ".env"))
    name, kwargs = model_settings(a.backend, a.model, env_vars)
    class PlainTextModel(LitellmTextbasedModel):
        def _prepare_messages_for_api(self, messages):
            return plain_messages(messages)

    model = PlainTextModel(model_name=name, model_kwargs=kwargs, cost_tracking="ignore_errors",
                                  observation_template=pkg["model"]["observation_template"],
                                  format_error_template=pkg["model"]["format_error_template"])
    with open(PASSWORD_FILE, encoding="utf-8") as f:
        password = f.read().strip()
    os.makedirs(os.path.join(AGENT_HOME, "logs"), exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    traj = os.path.join(AGENT_HOME, "logs", f"{stamp}-mswea-{a.backend}-{a.prompt}.traj.json")

    t0, rc, status = time.time(), 0, ""
    env = None
    try:
        env = SshPtyEnvironment(password=password)
        agent = DefaultAgent(model, env, system_template=pkg["agent"]["system_template"],
                             instance_template=ours["instance_template"], step_limit=a.steps, cost_limit=0, wall_time_limit_seconds=WALL_LIMIT_S,
                             output_path=traj)
        result = agent.run(ours["tasks"][a.prompt])
        status = str((result or {}).get("exit_status", ""))
    except Exception as e:                       # noqa: BLE001  a failed run is still a run: log it
        rc, status = 1, type(e).__name__
    finally:
        if env is not None:
            env.close()
    t1 = time.time()
    ledger.append(a.ledger, "ai_agent", tool, "agentlab", t0, t1,
                  notes=f"steps={a.steps} rc={rc} status={status} log={traj}")
    print(f"agent run done: rc={rc} status={status} {t1 - t0:.1f}s log={traj}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
