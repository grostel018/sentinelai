#!/bin/bash
# Installs (or removes) Skynet session recording on the VICTIM VM.
#     sudo bash deploy/install-capture.sh install
#     sudo bash deploy/install-capture.sh remove
#
# install:
#   /usr/local/bin/skynet-record-shell        the ForceCommand wrapper (victim/session_capture/record-shell)
#   /etc/ssh/sshd_config.d/50-skynet.conf     ForceCommand for deploy, testuser, agentlab, backup-svc
#   /var/log/skynet-sessions                  recordings (1777: every lab user can write its own files)
#   user "deploy" (the owner) if missing, with the kali user's authorized_keys
# sshd -t runs before every reload; a bad config is rolled back so SSH never breaks.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo: sudo bash $0 install|remove"; exit 1; }
cd "$(dirname "$0")/.."
CONF=/etc/ssh/sshd_config.d/50-skynet.conf
WRAPPER=/usr/local/bin/skynet-record-shell
DIR=/var/log/skynet-sessions

reload_sshd() {
  if ! sshd -t; then
    echo "sshd -t failed; rolling back $CONF"
    rm -f "$CONF"
    sshd -t && systemctl reload ssh
    exit 1
  fi
  systemctl reload ssh
}

case "${1:-}" in
  install)
    install -o root -g root -m 0755 victim/session_capture/record-shell "$WRAPPER"
    install -d -m 1777 "$DIR"
    if ! id deploy >/dev/null 2>&1; then
      useradd -m -s /bin/bash deploy
      KEYS="/home/${SUDO_USER:-kali}/.ssh/authorized_keys"
      if [ -f "$KEYS" ]; then
        install -d -o deploy -g deploy -m 0700 /home/deploy/.ssh
        install -o deploy -g deploy -m 0600 "$KEYS" /home/deploy/.ssh/authorized_keys
      fi
      echo "created user deploy (owner) with ${SUDO_USER:-kali}'s SSH keys"
    fi
    install -o root -g root -m 0644 victim/session_capture/sshd-skynet.conf "$CONF"
    reload_sshd
    echo "Session capture installed. Recordings: $DIR"
    ;;
  remove)
    rm -f "$CONF"
    reload_sshd
    rm -f "$WRAPPER"
    echo "Session capture removed (recordings in $DIR kept)."
    ;;
  *)
    echo "usage: sudo bash $0 install|remove"; exit 2 ;;
esac
