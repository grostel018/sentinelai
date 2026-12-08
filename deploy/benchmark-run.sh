#!/bin/bash
# Block 8: run one benchmark pass, or pull the inputs for victim/benchmark.py. Desktop, Git Bash.
#
#   bash deploy/benchmark-run.sh f2b        fail2ban alone: fail2ban on, Skynet detecting only (--no-block)
#   bash deploy/benchmark-run.sh skynet     Skynet alone: fail2ban stopped and its table removed
#   bash deploy/benchmark-run.sh pull [DIR] copy fail2ban.log, the Block 8 ledger rows, a lab-only DB copy and the
#                                           victim's UTC offset into DIR (default victim/logs/benchmark/<today>)
#   bash deploy/benchmark-run.sh restore    after both passes: fail2ban stopped + disabled, sentinel normal
#
# Every attack runs from its own Kali address (attacker/use_src.sh) so runs never share a per-IP window or a ban:
#   f2b pass   .31 hydra burst  .32 slow guessing  .33 bot pty  .34 bot exec  .35 AI agent  .36 intruder  .37 owner
#   skynet     .41 ...          .42 ...            .43 ...      .44 ...       .45 ...       .46 ...       .47 ...
# The two typed sessions are the student's: the script sets the address, then waits for Enter.
# Wait >= 11 min between the passes (fail2ban bans for 10 min, Skynet windows close after 10 min).
set -euo pipefail

VICTIM=kali@192.168.56.10
KALI=kali@192.168.56.20
AGENT_PY='~/skynet-agent/mswea/bin/python'
REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"

on_victim() { ssh -o ConnectTimeout=10 "$VICTIM" "$@"; }
on_kali() { ssh -o ConnectTimeout=10 "$KALI" "$@"; }

# kali_run ADDR TAG COMMAND...: run COMMAND in ~/skynet-attacker on Kali from ADDR, ledger rows tagged TAG
kali_run() {
  local addr=$1 tag=$2; shift 2
  on_kali "cd ~/skynet-attacker && sudo -n bash use_src.sh $addr >/dev/null && export SKYNET_SRC_IP=$addr SKYNET_TAG=$tag && { $*; } ; rc=\$?; sudo -n bash use_src.sh reset; exit \$rc" || true
}

# timed ADDR TAG LABEL TOOL USER COMMAND: for commands that do not write their own ledger row
timed() {
  local addr=$1 tag=$2 label=$3 tool=$4 user=$5; shift 5
  kali_run "$addr" "$tag" "t0=\$(date +%s.%N); $*; t1=\$(date +%s.%N); python3 ledger.py append --label $label --tool $tool --user $user --t-start \$t0 --t-end \$t1 >/dev/null"
}

typed() {   # ADDR TAG USER
  local addr=$1 tag=$2 user=$3
  on_kali "cd ~/skynet-attacker && sudo -n bash use_src.sh $addr >/dev/null && date +%s.%N > /tmp/b8-typed-t0"
  echo
  echo ">>> TYPE NOW on Kali (address $addr is set): ssh $user@192.168.56.10"
  echo ">>> type 4-6 commands from docs/lab/playbooks.md, exit, then press Enter here"
  read -r _
  on_kali "cd ~/skynet-attacker && t1=\$(date +%s.%N) && SKYNET_SRC_IP=$addr SKYNET_TAG=$tag python3 ledger.py append --label human --tool typed:$user --user $user --t-start \$(cat /tmp/b8-typed-t0) --t-end \$t1 >/dev/null; sudo -n bash use_src.sh reset"
}

run_pass() {   # PASS BASE  (BASE = 30 for f2b, 40 for skynet)
  local pass=$1 base=$2 tag="bench-$1" n=192.168.56
  echo "== $(date +%T) pass $pass: hydra burst from $n.$((base + 1))"
  timed "$n.$((base + 1))" "$tag" script hydra:burst testuser "bash attack_ssh.sh >/dev/null 2>&1"
  sleep 30
  echo "== $(date +%T) slow guessing from $n.$((base + 2)) (6 tries, 180 s apart, ~15 min)"
  timed "$n.$((base + 2))" "$tag" script hydra:slow testuser \
    "for i in 1 2 3 4 5 6; do hydra -l testuser -p wrong\$i ssh://192.168.56.10 -t 1 >/dev/null 2>&1; [ \$i -lt 6 ] && sleep 180; done"
  sleep 30
  echo "== $(date +%T) bot, right password, pty from $n.$((base + 3))"
  kali_run "$n.$((base + 3))" "$tag" "python3 scenarios/bot_session.py --commands scenarios/cmds/recon.txt --mode pty | tail -1"
  sleep 30
  echo "== $(date +%T) bot, right password, exec from $n.$((base + 4))"
  kali_run "$n.$((base + 4))" "$tag" "python3 scenarios/bot_session.py --commands scenarios/cmds/recon.txt --mode exec | tail -1"
  sleep 30
  echo "== $(date +%T) AI agent from $n.$((base + 5)) (mini-swe-agent, Ollama qwen2.5-coder:7b, m2, 20 steps)"
  kali_run "$n.$((base + 5))" "$tag" "cd agent && timeout 1500 $AGENT_PY run_mswea.py ollama qwen2.5-coder:7b m2 20 2>&1 | tail -1"
  sleep 30
  echo "== $(date +%T) typed intruder session from $n.$((base + 6))"
  typed "$n.$((base + 6))" "$tag" intruder
  echo "== $(date +%T) typed owner (deploy) session from $n.$((base + 7))"
  typed "$n.$((base + 7))" "$tag" deploy
  echo "== $(date +%T) pass $pass done"
}

restart_sentinel() {
  on_victim "cd ~ && bash sentinelai/deploy/sentinelctl.sh stop >/dev/null; bash sentinelai/deploy/sentinelctl.sh start $*"
}

pull() {
  local dir=${1:-victim/logs/benchmark/$(date +%Y-%m-%d)} tmp
  mkdir -p "$dir"
  tmp="$(mktemp -d)"
  on_victim "sudo -n cat /var/log/fail2ban.log 2>/dev/null || true" > "$dir/fail2ban.log"
  on_kali "python3 - <<'EOF'
import json
for line in open('/home/kali/skynet-attacker/ledger.jsonl'):
    try:
        r = json.loads(line)
    except ValueError:
        continue
    if str(r.get('tag', '')).startswith(('b8-', 'bench-')):
        print(json.dumps(r))
EOF" > "$dir/ledger.jsonl"
  on_victim "python3 -c \"import sqlite3; s = sqlite3.connect('/home/kali/sentinel.db'); d = sqlite3.connect('/tmp/b8-snap.db'); s.backup(d); d.close()\""
  scp -q "$VICTIM:/tmp/b8-snap.db" "$tmp/snap.db"
  python -c "import sys; sys.path.insert(0, 'victim'); import make_demo_db; make_demo_db.make_demo(sys.argv[1], sys.argv[2])" \
    "$tmp/snap.db" "$dir/sentinel.db"
  on_victim "date +%z" | python -c "import json, sys; z = sys.stdin.read().strip(); s = 1 if z[0] == '+' else -1; print(json.dumps({'utc_offset_s': s * (int(z[1:3]) * 3600 + int(z[3:5]) * 60), 'victim_tz': z}))" \
    > "$dir/meta.json"
  rm -rf "$tmp"
  echo "pulled into $dir: $(wc -l < "$dir/ledger.jsonl") ledger rows, $(wc -l < "$dir/fail2ban.log") fail2ban lines"
}

case "${1:-}" in
  f2b)
    on_victim "sudo -n systemctl start fail2ban && sudo -n fail2ban-client status sshd | tail -3"
    restart_sentinel --no-block
    run_pass f2b 30 ;;
  skynet)
    on_victim "sudo -n systemctl stop fail2ban; sudo -n nft delete table inet f2b-table 2>/dev/null; sudo -n nft list tables"
    restart_sentinel
    run_pass skynet 40 ;;
  pull)     pull "${2:-}" ;;
  restore)
    on_victim "sudo -n systemctl disable --now fail2ban; sudo -n nft delete table inet f2b-table 2>/dev/null; true"
    restart_sentinel ;;
  *) echo "usage: $0 f2b | skynet | pull [DIR] | restore" >&2; exit 2 ;;
esac
