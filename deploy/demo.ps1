# SentinelAI recorded-demo launcher (run on the DESKTOP).
#
# Starts the dashboard and the live pipeline. The pipeline reads the victim's logs over SSH,
# scores every IP with the ML model, explains incidents with the LLM, and blocks on the victim
# over SSH. Then you run attacks from Kali and record the dashboard.
#
#   powershell -File deploy\demo.ps1            # start
#   powershell -File deploy\demo.ps1 -Stop      # stop
#
# Demo script to narrate:
#   1. Normal attack  (on Kali):  bash attacker/attack_ssh.sh
#        -> rule incident "ssh_bruteforce", IP blocked automatically, LLM explains it.
#   2. Stealth attack (on Kali):  for i in $(seq 1 6); do hydra -l testuser -p wrong$i ssh://192.168.56.10 -t 1; sleep 25; done
#        -> NO rule fires (valid user, slow), but the AI raises an "ml_anomaly" alert. This is the money shot.
#        (Note: use testuser, a VALID account; -l admin would trip the enumeration rule instead.)
#   3. Ask the assistant on the dashboard: "why was <ip> blocked?", "who is the top attacker?"
param([switch]$Stop, [string]$Victim = "kali@192.168.56.10", [int]$Port = 8787)

$root = Split-Path -Parent $PSScriptRoot
$db = Join-Path $root "sentinel-demo.db"

if ($Stop) {
    Get-CimInstance Win32_Process -Filter "name='python.exe'" |
        Where-Object { $_.CommandLine -match 'sentinel\.py|dashboard\.py' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    Get-Process ssh -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -match 'tail -n0 -F' } | Stop-Process -Force -ErrorAction SilentlyContinue
    Write-Output "demo stopped"
    return
}

Push-Location $root
try {
    Remove-Item $db, "$db-wal", "$db-shm" -ErrorAction SilentlyContinue
    # Dashboard (background)
    Start-Process -WindowStyle Hidden python -ArgumentList @(
        "victim/dashboard.py", "--db", $db, "--port", "$Port", "--config", "deploy/demo-config.toml")
    Start-Sleep -Seconds 1
    Write-Output "Dashboard: http://127.0.0.1:$Port/   (open this and record it)"
    Write-Output "Pipeline is now following the victim's logs. Run attacks from Kali. Ctrl-C to stop the pipeline."
    # Pipeline (foreground): stream victim logs -> desktop pipeline
    $tail = "tail -n0 -F /var/log/auth.log /var/log/nginx/access.log"
    & ssh -o BatchMode=yes $Victim $tail | python victim/sentinel.py --stdin --config deploy/demo-config.toml --db $db
}
finally {
    Pop-Location
}
