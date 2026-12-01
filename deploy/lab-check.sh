#!/bin/bash
# Is the lab ready? One line per check (OK / FAIL / INFO), exit 1 on any FAIL. Run on the desktop:
#     bash deploy/lab-check.sh
# Env: VICTIM (kali@192.168.56.10), KALI (kali@192.168.56.20), VBOXMANAGE (Windows path to VBoxManage.exe).
# Logic and thresholds: deploy/lab_check.py (tested by victim/tests/test_lab_check.py).
cd "$(dirname "$0")/.." || exit 1
exec python deploy/lab_check.py "$@"
