#!/bin/bash
# Lab time sync: the victim's chrony serves time to the lab network, Kali syncs from it.
#
# Why: the attack ledger is written with Kali's clock and sessions with the victim's. Kali has no
# internet (so no NTP) and drifted ~0.7 s/hour (measured 2026-11-27), which moved sessions into the
# wrong ledger run. See docs/lab-notebook.md, "Bug hunt 2".
#
#   sudo bash deploy/lab-timesync.sh victim     on the victim (192.168.56.10)
#   sudo bash deploy/lab-timesync.sh kali       on Kali (192.168.56.20)
#   sudo bash deploy/lab-timesync.sh remove-victim | remove-kali
#
# Safe to run twice. Lab subnet only: the victim answers NTP for 192.168.56.0/24 and nothing else.
set -euo pipefail

LAB_NET=192.168.56.0/24
VICTIM=192.168.56.10
CHRONY_CONF=/etc/chrony/chrony.conf
MARK_BEGIN="# >>> skynet-lab timesync"
MARK_END="# <<< skynet-lab timesync"
TIMESYNCD_DROPIN=/etc/systemd/timesyncd.conf.d/skynet-lab.conf

strip_block() {   # remove our block from chrony.conf (if any)
  sed -i "/^$MARK_BEGIN\$/,/^$MARK_END\$/d" "$CHRONY_CONF"
}

case "${1:-}" in
  victim)
    [ -e "$CHRONY_CONF.skynet-orig" ] || cp "$CHRONY_CONF" "$CHRONY_CONF.skynet-orig"
    strip_block
    cat >> "$CHRONY_CONF" <<EOF
$MARK_BEGIN
# Serve time to the lab only. 'local' keeps serving when the internet is gone (offline demo laptop).
allow $LAB_NET
local stratum 10
$MARK_END
EOF
    if ! chronyd -p -f "$CHRONY_CONF" >/dev/null 2>&1; then
      echo "chrony config check failed; restoring the original" >&2
      cp "$CHRONY_CONF.skynet-orig" "$CHRONY_CONF"
      exit 1
    fi
    systemctl restart chrony
    if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
      ufw allow from "$LAB_NET" to any port 123 proto udp comment "skynet-lab ntp" >/dev/null
    fi
    echo "victim: chrony serves time to $LAB_NET"
    ;;
  kali)
    mkdir -p "$(dirname "$TIMESYNCD_DROPIN")"
    printf '[Time]\nNTP=%s\nFallbackNTP=\n' "$VICTIM" > "$TIMESYNCD_DROPIN"
    timedatectl set-ntp true
    systemctl restart systemd-timesyncd
    echo "kali: systemd-timesyncd syncs from $VICTIM"
    ;;
  remove-victim)
    strip_block
    systemctl restart chrony
    if command -v ufw >/dev/null; then ufw delete allow from "$LAB_NET" to any port 123 proto udp >/dev/null 2>&1 || true; fi
    echo "victim: lab time serving removed"
    ;;
  remove-kali)
    rm -f "$TIMESYNCD_DROPIN"
    systemctl restart systemd-timesyncd
    echo "kali: drop-in removed"
    ;;
  *)
    echo "usage: sudo bash $0 victim|kali|remove-victim|remove-kali" >&2
    exit 2
    ;;
esac
