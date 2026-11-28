#!/bin/bash
# One-command data-collection session for the student. Opens the SSH session, records its exact
# start/end, and writes the ledger row automatically. No manual timestamps.
#
#   On the DESKTOP (Git Bash):  bash attacker/collect.sh owner
#   On KALI:                    bash ~/skynet-attacker/collect.sh human
#
# owner : logs in as deploy@victim from the desktop (key), labelled owner, src 192.168.56.1
# human : logs in as testuser@victim from Kali (password 'letmein'), labelled human, src 192.168.56.20
#
# Type normally; when you are done, type `exit`. The session is recorded on the victim and logged here.
set -u
VICTIM=192.168.56.10
HERE="$(cd "$(dirname "$0")" && pwd)"
PY="$(command -v python3 || command -v python)"
LEDGER_PY="$HERE/ledger.py"
LEDGER_FILE="$HERE/ledger.jsonl"

ROLE="${1:-}"
case "$ROLE" in
  owner) USER=deploy;   LABEL=owner; SRC=192.168.56.1 ;;
  human) USER=testuser; LABEL=human; SRC=192.168.56.20 ;;
  *) echo "usage: $0 owner   (on the desktop)"; echo "       $0 human   (on Kali)"; exit 2 ;;
esac

# Clock guard: the victim clock must match this machine, or the ledger row will not match the
# recorded session. If it drifted, fix it before the session (uses the victim's passwordless sudo).
VNOW=$(ssh -o BatchMode=yes -o ConnectTimeout=8 kali@"$VICTIM" 'date +%s' 2>/dev/null)
NOW=$(date +%s)
if [ -n "$VNOW" ]; then
  DIFF=$(( NOW>VNOW ? NOW-VNOW : VNOW-NOW ))
  if [ "$DIFF" -gt 3 ]; then
    echo "victim clock is off by ~${DIFF}s; stepping it..."
    ssh -o BatchMode=yes kali@"$VICTIM" 'sudo -n chronyc makestep' >/dev/null 2>&1
  fi
fi

echo ">>> $LABEL session starting. Log in, do your thing, then type: exit"
T0=$(date +%s.%N)
if [ "$ROLE" = owner ]; then
  ssh -o StrictHostKeyChecking=accept-new "$USER@$VICTIM"
else
  echo "    (password for testuser is: letmein)"
  ssh -o StrictHostKeyChecking=accept-new -o PubkeyAuthentication=no "$USER@$VICTIM"
fi
T1=$(date +%s.%N)

"$PY" "$LEDGER_PY" append --path "$LEDGER_FILE" --label "$LABEL" --tool playbook --user "$USER" \
  --src-ip "$SRC" --t-start "$T0" --t-end "$T1" >/dev/null \
  && echo ">>> logged: $LABEL session, $(awk "BEGIN{printf \"%.0f\", $T1-$T0}")s. Thanks - do another on a different day." \
  || echo ">>> WARNING: session recorded on the victim but ledger write failed; tell Claude the rough time."
