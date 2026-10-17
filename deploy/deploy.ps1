# Copies the code to the victim VM and runs the tests there (Linux). No GitHub pull or NAT toggle needed.
# Usage:  powershell -File deploy\deploy.ps1 [-Target kali@192.168.56.10]
param([string]$Target = "kali@192.168.56.10")

$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    tar -cf - victim deploy | ssh -o BatchMode=yes $Target "mkdir -p ~/sentinel-scratch && tar -xf - -C ~/sentinel-scratch && cd ~/sentinel-scratch && python3 -m unittest discover -s victim/tests 2>&1 | tail -6"
} finally {
    Pop-Location
}
