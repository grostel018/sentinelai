#!/bin/bash
# Installs the SentinelAI firewall helper on the VICTIM VM. Run once, with sudo:
#     sudo bash deploy/install-enforcer.sh
#
# What it changes (nothing else is touched):
#   /usr/local/sbin/sentinel-nft      the helper (root-owned, 0755)
#   /etc/sentinel/whitelist           addresses that can never be blocked (created only if missing)
#   /etc/sudoers.d/sentinel           lets the invoking user run that ONE program as root, no password
#   nftables table "inet sentinel"    one timeout set + one input chain that drops set members
#
# To undo:  sudo rm /usr/local/sbin/sentinel-nft /etc/sudoers.d/sentinel && sudo nft delete table inet sentinel
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo: sudo bash $0"; exit 1; }
cd "$(dirname "$0")/.."
[ -f victim/sentinel_nft.py ] || { echo "victim/sentinel_nft.py not found; run from the repository copy"; exit 1; }
command -v nft >/dev/null || { echo "nft not found; install it first: sudo apt install nftables"; exit 1; }

RUN_USER="${SUDO_USER:-}"
[ -n "$RUN_USER" ] && [ "$RUN_USER" != "root" ] || { echo "Run it through sudo from your normal user (not a root shell)"; exit 1; }

install -o root -g root -m 0755 victim/sentinel_nft.py /usr/local/sbin/sentinel-nft

install -d -o root -g root -m 0755 /etc/sentinel
if [ ! -f /etc/sentinel/whitelist ]; then
  cat > /etc/sentinel/whitelist <<'EOF'
# Addresses that can never be blocked. One address or CIDR range per line.
192.168.56.1     # host machine (management)
192.168.56.10    # this victim VM
EOF
  chown root:root /etc/sentinel/whitelist
  chmod 0644 /etc/sentinel/whitelist
fi

tmp="$(mktemp)"
echo "$RUN_USER ALL=(root) NOPASSWD: /usr/local/sbin/sentinel-nft" > "$tmp"
visudo -cf "$tmp" >/dev/null || { echo "sudoers syntax check failed; nothing installed"; rm -f "$tmp"; exit 1; }
install -o root -g root -m 0440 "$tmp" /etc/sudoers.d/sentinel
rm -f "$tmp"

/usr/local/sbin/sentinel-nft setup
echo "Installed. Whitelist:"; grep -v '^#' /etc/sentinel/whitelist
echo "Test as $RUN_USER:  sudo -n /usr/local/sbin/sentinel-nft list"
