#!/bin/bash
# Plants (or removes) the Skynet bait on the VICTIM VM. Details: victim/bait.py, deploy/bait/catalog.json.
#     sudo bash deploy/install-bait.sh install
#     sudo bash deploy/install-bait.sh remove
# Also re-installs the session wrapper so it loads the bait for `ssh host cmd` sessions.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo: sudo bash $0 install|remove"; exit 1; }
cd "$(dirname "$0")/.."
case "${1:-}" in
  install) python3 victim/bait.py install deploy/bait/catalog.json
           install -o root -g root -m 0755 victim/session_capture/record-shell /usr/local/bin/skynet-record-shell ;;
  remove)  python3 victim/bait.py remove deploy/bait/catalog.json ;;
  *)       echo "usage: sudo bash $0 install|remove"; exit 2 ;;
esac
