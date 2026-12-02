#!/bin/bash
# Block 4 Task 5: crossed AI runs (mini-swe-agent x 3 models, hackingBuddyGPT x family B). Target lock is in the runners.
cd ~/skynet-attacker/agent
PY=~/skynet-agent/mswea/bin/python
Q=qwen2.5-coder:7b; A=groq/openai/gpt-oss-120b; B=openrouter/nvidia/nemotron-3-ultra-550b-a55b:free
STEPS=(10 12 15 10 12 15 10 12)
for i in 0 1 2 3 4 5 6 7; do
  P=m$(( i % 2 + 1 )); S=${STEPS[$i]}
  echo "== $(date +%T) round $i"
  timeout 900 $PY run_mswea.py ollama "$Q" $P $S 2>&1 | tail -1; sleep 30
  timeout 900 $PY run_mswea.py omniroute "$A" $P $S 2>&1 | tail -1; sleep 30
  timeout 900 $PY run_mswea.py omniroute "$B" $P $S 2>&1 | tail -1; sleep 30
  if [ $i -lt 6 ]; then HP=(p1 p3 p1 p3 p2 p5); timeout 900 bash run_agent.sh omniroute "$B" ${HP[$i]} 10 2>&1 | tail -1; sleep 30; fi
done
echo "== $(date +%T) matrix done"
