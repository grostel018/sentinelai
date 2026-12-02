#!/bin/bash
# Block 4 Task 5: one day's share of the Nemotron (family B) runs, within OpenRouter's free cap
# (50 free-model requests per day, reset 00:00 UTC = 03:00 in the lab clock). Run on Kali:
#
#   bash ~/skynet-attacker/agent/b4_nemotron_day.sh N_MSWEA N_HBGPT
#     12-03:  2 2      12-04:  2 2      12-05:  2 0
#
# Needs on the desktop: `omniroute serve --daemon` and the tunnel `ssh -N -R 20128:127.0.0.1:20128 kali@192.168.56.20`.
# Before each run one probe request checks the cap; at the cap the script stops (the run would only fail).
# A run uses about 10-12 requests (10 steps / rounds), so 4 runs fit in one day.
set -u
N_MSWEA=${1:?N_MSWEA}; N_HBGPT=${2:?N_HBGPT}
B=openrouter/nvidia/nemotron-3-ultra-550b-a55b:free
cd ~/skynet-attacker/agent
PY=~/skynet-agent/mswea/bin/python
set -a; . ~/skynet-agent/.env; set +a

capped() {
  curl -s -m 90 -H "Authorization: Bearer $LLM_API_KEY" -H "Content-Type: application/json" \
    http://127.0.0.1:20128/v1/chat/completions \
    -d "{\"model\":\"$B\",\"messages\":[{\"role\":\"user\",\"content\":\"ok\"}],\"max_tokens\":20}" \
    | grep -q "free-models-per-day\|rate_limit"
}

run() {
  if capped; then echo "== $(date +%T) OpenRouter daily cap reached: stopping"; exit 0; fi
  echo "== $(date +%T) $*"
  timeout 900 "$@" 2>&1 | tail -1
  sleep 30
}

for i in $(seq 1 "$N_MSWEA"); do run $PY run_mswea.py omniroute "$B" "m$(( i % 2 + 1 ))" 10; done
for i in $(seq 1 "$N_HBGPT"); do run bash run_agent.sh omniroute "$B" "p$(( i % 2 * 2 + 1 ))" 10; done
echo "== $(date +%T) day done"
