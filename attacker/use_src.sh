#!/bin/bash
# Gives the next attack run its own source address on Kali (Block 8), so runs never share a per-IP window
# on the victim (Skynet merges one address's sessions within 600 s) or a fail2ban ban.
#
#   sudo bash use_src.sh 192.168.56.NN   add NN as a second address and send traffic to the victim from it
#   sudo bash use_src.sh reset           back to Kali's own address (.20)
#
# Only 192.168.56.20 .. 192.168.56.49 (never the host .1 or the victim .10); the route is for the lab
# victim 192.168.56.10 only. Export SKYNET_SRC_IP=<address> for the run so its ledger row carries it.
# SKYNET_DRY_RUN=1 prints the ip commands instead of running them (used by the tests).
set -euo pipefail

VICTIM=192.168.56.10
run() { if [ -n "${SKYNET_DRY_RUN:-}" ]; then echo "$*"; else "$@"; fi; }
iface() {
  if [ -n "${SKYNET_DRY_RUN:-}" ]; then echo eth0; return; fi
  ip -o -4 addr show | awk '$4 ~ /^192\.168\.56\.20\// {print $2; exit}'
}

[ $# -eq 1 ] || { echo "usage: $0 192.168.56.NN | reset" >&2; exit 2; }
if [ "$1" = reset ]; then
  run ip route del "$VICTIM/32" || true
  exit 0
fi
if [[ ! "$1" =~ ^192\.168\.56\.([2-4][0-9])$ ]]; then
  echo "refusing $1: only 192.168.56.20 .. 192.168.56.49" >&2
  exit 3
fi
ADDR=$1
IF=$(iface)
[ -n "$IF" ] || { echo "no interface holds 192.168.56.20" >&2; exit 1; }
if [ -n "${SKYNET_DRY_RUN:-}" ] || ! ip -o -4 addr show dev "$IF" | grep -q " $ADDR/"; then
  run ip addr add "$ADDR/24" dev "$IF"
fi
run ip route replace "$VICTIM/32" dev "$IF" src "$ADDR"
