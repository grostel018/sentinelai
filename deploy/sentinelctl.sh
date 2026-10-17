#!/bin/bash
# Start, stop or inspect the live SentinelAI pipeline on the victim VM (runs as the normal user).
#   bash deploy/sentinelctl.sh start [--no-llm]   bash deploy/sentinelctl.sh stop
#   bash deploy/sentinelctl.sh status             bash deploy/sentinelctl.sh log
set -u
cd "$(dirname "$0")/.."
PIDFILE=/tmp/sentinel.pid
OUT=/tmp/sentinel.out
ERR=/tmp/sentinel.err
DB="${SENTINEL_DB:-$HOME/sentinel.db}"

running() { [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }

case "${1:-status}" in
  start)
    running && { echo "already running (pid $(cat "$PIDFILE"))"; exit 0; }
    shift
    nohup python3 victim/sentinel.py --db "$DB" --follow /var/log/auth.log \
          --follow /var/log/nginx/access.log "$@" > "$OUT" 2> "$ERR" < /dev/null &
    echo $! > "$PIDFILE"
    sleep 1
    running && echo "started (pid $(cat "$PIDFILE")), db $DB" || { echo "failed to start:"; cat "$ERR"; exit 1; }
    ;;
  stop)
    running && kill "$(cat "$PIDFILE")" && echo stopped || echo "not running"
    rm -f "$PIDFILE"
    ;;
  status)
    running && echo "running (pid $(cat "$PIDFILE"))" || echo "not running"
    ;;
  log)
    cat "$ERR" "$OUT" 2>/dev/null
    ;;
  *)
    echo "usage: $0 start|stop|status|log"; exit 2
    ;;
esac
