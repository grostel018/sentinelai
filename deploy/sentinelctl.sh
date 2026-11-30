#!/bin/bash
# Start, stop or inspect the live SentinelAI pipeline on the victim VM (runs as the normal user).
#   bash deploy/sentinelctl.sh start [--no-llm]   bash deploy/sentinelctl.sh stop
#   bash deploy/sentinelctl.sh status             bash deploy/sentinelctl.sh log
set -u
cd "$(dirname "$0")/.."
DB="${SENTINEL_DB:-$HOME/sentinel.db}"
PORT="${SENTINEL_PORT:-8787}"
SESSIONS="${SKYNET_SESSION_DIR:-/var/log/skynet-sessions}"   # operator model input (install-capture.sh)

# $1 = component (sentinel|dashboard); the rest mirror start/stop/status/log per component.
pidfile() { echo "/tmp/$1.pid"; }
running() { local f; f=$(pidfile "$1"); [ -f "$f" ] && kill -0 "$(cat "$f")" 2>/dev/null; }
save()    { echo "$1" > "$(pidfile "$2")"; }

start_sentinel() {
  running sentinel && { echo "sentinel already running"; return; }
  local extra=()
  [ -d "$SESSIONS" ] && extra=(--sessions-dir "$SESSIONS")
  nohup python3 victim/sentinel.py --db "$DB" --follow /var/log/auth.log \
        --follow /var/log/nginx/access.log "${extra[@]}" "$@" > /tmp/sentinel.out 2> /tmp/sentinel.err < /dev/null &
  save $! sentinel; sleep 1
  running sentinel && echo "sentinel started (db $DB)" || { echo "sentinel failed:"; cat /tmp/sentinel.err; }
}

start_dashboard() {
  running dashboard && { echo "dashboard already running"; return; }
  nohup python3 victim/dashboard.py --db "$DB" --host 0.0.0.0 --port "$PORT" \
        > /tmp/dashboard.out 2>&1 < /dev/null &
  save $! dashboard; sleep 1
  running dashboard && echo "dashboard started (port $PORT)" || { echo "dashboard failed:"; cat /tmp/dashboard.out; }
}

stop_one() { running "$1" && { kill "$(cat "$(pidfile "$1")")"; echo "$1 stopped"; } || echo "$1 not running"; rm -f "$(pidfile "$1")"; }

case "${1:-status}" in
  start)      shift; start_sentinel "$@" ;;
  dashboard)  start_dashboard ;;
  start-all)  shift; start_sentinel "$@"; start_dashboard ;;
  stop)       stop_one sentinel; stop_one dashboard ;;
  status)     for c in sentinel dashboard; do running "$c" && echo "$c running" || echo "$c stopped"; done ;;
  log)        cat /tmp/sentinel.err /tmp/sentinel.out 2>/dev/null ;;
  *)          echo "usage: $0 start|dashboard|start-all|stop|status|log"; exit 2 ;;
esac
