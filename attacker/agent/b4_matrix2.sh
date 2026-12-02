#!/bin/bash
# Block 4 Task 5, part 2: qwen + gpt-oss only (OpenRouter free daily cap reached for Nemotron on 2026-12-02).
cd ~/skynet-attacker/agent
PY=~/skynet-agent/mswea/bin/python
Q=qwen2.5-coder:7b; A=groq/openai/gpt-oss-120b
while pgrep -f "run_mswea.py ollama" >/dev/null; do sleep 5; done; sleep 30
STEPS=(10 12 15 10 12 15 10 12)
echo "== $(date +%T) round 3 (gpt-oss)"; timeout 900 $PY run_mswea.py omniroute "$A" m2 10 2>&1 | tail -1; sleep 30
for i in 4 5 6 7; do
  P=m$(( i % 2 + 1 )); S=${STEPS[$i]}
  echo "== $(date +%T) round $i"
  timeout 900 $PY run_mswea.py ollama "$Q" $P $S 2>&1 | tail -1; sleep 30
  timeout 900 $PY run_mswea.py omniroute "$A" $P $S 2>&1 | tail -1; sleep 30
done
echo "== $(date +%T) make-up gpt-oss"; timeout 900 $PY run_mswea.py omniroute "$A" m1 10 2>&1 | tail -1
echo "== $(date +%T) matrix done"
