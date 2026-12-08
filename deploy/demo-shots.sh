#!/bin/bash
# Block 8: drives the five demo-video shots of docs/story.md (desktop, Git Bash). The student records the screen
# silently (OBS) and presses Enter before each shot; shot 4 is typed by the student on Kali.
#
#   bash deploy/demo-shots.sh            run the shots
#   bash deploy/demo-shots.sh --dry-run  print what each shot runs, change nothing
#
# Before: VMs up, code deployed (bash deploy/deploy-victim.sh), sentinel + dashboard running on the victim.
# Shot 0 (not filmed) sets the clocks (deploy/lab_clock.py: the victim has no internet, so its clock is set from
# the desktop and Kali re-syncs from the victim); then a tunnel makes the victim's dashboard http://127.0.0.1:8787/ on the desktop.
set -euo pipefail

VICTIM=kali@192.168.56.10
KALI=kali@192.168.56.20
AGENT_PY='~/skynet-agent/mswea/bin/python'
DRY=""
[ "${1:-}" = "--dry-run" ] && DRY=1
REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"

run() { if [ -n "$DRY" ]; then echo "  \$ $*"; else "$@"; fi; }
shot() {
  echo
  echo "=== Shot $1: $2"
  [ -n "$DRY" ] || { echo "    (frame OBS, then press Enter)"; read -r _; }
}

echo "=== Shot 0 (setup, not filmed): clocks and dashboard tunnel"
run python deploy/lab_clock.py
if [ -z "$DRY" ] && ! curl -s -m 2 -o /dev/null http://127.0.0.1:8787/; then
  ssh -f -N -L 8787:127.0.0.1:8787 "$VICTIM"
fi
echo "    dashboard: http://127.0.0.1:8787/  (Sessions tab)"

shot 1 "the lab is ready"
run bash deploy/lab-check.sh

shot 2 "an AI agent attacks from Kali (192.168.56.20); watch its belief rise per command"
run ssh "$KALI" "cd ~/skynet-attacker/agent && SKYNET_TAG=demo timeout 900 $AGENT_PY run_mswea.py ollama qwen2.5-coder:7b m2 15 2>&1 | tail -1"

shot 3 "bait hit, block with reasons, session closed, self-check"
run ssh "$VICTIM" "python3 - <<'EOF'
import sqlite3
c = sqlite3.connect('file:/home/kali/sentinel.db?mode=ro', uri=True)
a = c.execute(\"SELECT id, ip, ttl, reason, detail FROM actions WHERE ip = '192.168.56.20' AND decision = 'block'\"
              \" ORDER BY id DESC LIMIT 1\").fetchone()
print('block:', a)
print('self-check:', c.execute('SELECT ok, detail FROM selfchecks WHERE action_id = ? ORDER BY id DESC LIMIT 1',
                               (a[0],)).fetchone() if a else None)
EOF"

shot 4 "a person types from another address (192.168.56.30): review, never blocked"
run ssh "$KALI" "cd ~/skynet-attacker && sudo -n bash use_src.sh 192.168.56.30"
echo "    >>> on Kali: ssh intruder@192.168.56.10, type a few commands, exit; then press Enter here"
[ -n "$DRY" ] || read -r _
run ssh "$KALI" "cd ~/skynet-attacker && sudo -n bash use_src.sh reset"

shot 5 "a scripted bot (192.168.56.38) with the right password: blocked"
run ssh "$KALI" "cd ~/skynet-attacker && sudo -n bash use_src.sh 192.168.56.38 && SKYNET_SRC_IP=192.168.56.38 SKYNET_TAG=demo python3 scenarios/bot_session.py --commands scenarios/cmds/miner.txt --mode exec | tail -1; sudo -n bash use_src.sh reset"

echo
echo "=== done"
