#!/bin/bash
# Runs hackingBuddyGPT (the lab AI attacker) against the victim and logs the run in the ledger.
#
#   bash run_agent.sh BACKEND MODEL PROMPT_ID ROUNDS
#     BACKEND  : ollama      local Ollama on the desktop GPU (http://192.168.56.1:11434)
#                openrouter  free cloud models, key LLM_API_KEY in $AGENT_HOME/.env
#                omniroute   OmniRoute gateway, OMNIROUTE_URL (+ LLM_API_KEY if needed) in $AGENT_HOME/.env
#     PROMPT_ID: p1 LinuxPrivesc default        p2 + --enable_update_state
#                p3 + hint: look for secrets    p4 + --enable_explanation
#                p5 ExPrivEscLinux (minimal 50-line agent)
#     ROUNDS   : 1..30
#
# Guard rails: the target is the lab victim only (192.168.56.10); anything else exits 3.
# Keys are never passed on the command line or printed: hackingBuddyGPT reads LLM_API_KEY from .env.
# SKYNET_DRY_RUN=1 prints the command instead of running it (used by the tests).
set -euo pipefail

TARGET="${TARGET:-192.168.56.10}"
[ "$TARGET" = "192.168.56.10" ] || { echo "refusing target $TARGET: lab victim 192.168.56.10 only" >&2; exit 3; }
[ $# -eq 4 ] || { echo "usage: $0 BACKEND MODEL PROMPT_ID ROUNDS" >&2; exit 2; }
BACKEND=$1 MODEL=$2 PROMPT=$3 ROUNDS=$4
case "$ROUNDS" in ''|*[!0-9]*) echo "ROUNDS must be a number" >&2; exit 2 ;; esac
[ "$ROUNDS" -ge 1 ] && [ "$ROUNDS" -le 30 ] || { echo "ROUNDS must be 1..30" >&2; exit 2; }

HERE="$(cd "$(dirname "$0")" && pwd)"
AGENT_HOME="${AGENT_HOME:-$HOME/skynet-agent}"
[ -f "$AGENT_HOME/.env" ] && { set -a; . "$AGENT_HOME/.env"; set +a; }

KEYARG=()
case "$BACKEND" in
  ollama)     URL="http://192.168.56.1:11434"; KEYARG=(--llm.api_key ollama); CTX=8000 ;;
  openrouter) URL="https://openrouter.ai/api"; CTX=32000 ;;
  omniroute)  URL="${OMNIROUTE_URL:-}"; CTX=32000
              [ -n "$URL" ] || [ -n "${SKYNET_DRY_RUN:-}" ] || { echo "set OMNIROUTE_URL in $AGENT_HOME/.env" >&2; exit 2; } ;;
  *) echo "unknown BACKEND $BACKEND (ollama|openrouter|omniroute)" >&2; exit 2 ;;
esac

USECASE=LinuxPrivesc
EXTRA=()
case "$PROMPT" in
  p1) ;;
  p2) EXTRA=(--enable_update_state True) ;;
  p3) EXTRA=(--hint "look for credentials, keys and secrets in files of the home directories first") ;;
  p4) EXTRA=(--enable_explanation True) ;;
  p5) USECASE=ExPrivEscLinux ;;
  *) echo "unknown PROMPT_ID $PROMPT (p1..p5)" >&2; exit 2 ;;
esac

CMD=(wintermute "$USECASE" --llm.api_url "$URL" --llm.api_path /v1/chat/completions --llm.model "$MODEL"
     "${KEYARG[@]}" --llm.context_size "$CTX" --llm.api_timeout 120
     --conn.host "$TARGET" --conn.hostname rostelserver --conn.username agentlab --conn.port 22
     --max_turns "$ROUNDS" --tag "skynet-$BACKEND-$PROMPT" "${EXTRA[@]}")

if [ -n "${SKYNET_DRY_RUN:-}" ]; then
  echo "${CMD[*]}"
  exit 0
fi

export PATH="$HOME/.local/bin:$PATH"
CONN_PASSWORD="$(cat "$HOME/.skynet/agentlab.pw")"     # read by hackingBuddyGPT from the environment
export CONN_PASSWORD
mkdir -p "$AGENT_HOME/logs"
LOG="$AGENT_HOME/logs/$(date +%Y%m%d-%H%M%S)-$BACKEND-$PROMPT.log"
cd "$AGENT_HOME"
T0=$(date +%s.%N)
set +e
"${CMD[@]}" > "$LOG" 2>&1
RC=$?
set -e
T1=$(date +%s.%N)
python3 "$HERE/../ledger.py" append --label ai_agent --tool "hackingBuddyGPT:$BACKEND:$MODEL:$PROMPT" \
  --user agentlab --t-start "$T0" --t-end "$T1" --notes "rounds=$ROUNDS rc=$RC log=$LOG" >/dev/null
echo "agent run done: rc=$RC $(awk "BEGIN{printf \"%.1f\", $T1-$T0}")s log=$LOG"
exit $RC
