# Švábenský et al., shell commands of hands-on cybersecurity training (held-out humans)

- Source: Zenodo record 6670113 (`data.zip`, 412.4 kB, md5 3ef1a76ef43904e0842fca98e613cca7), licence **CC BY 4.0**; paper: Data in Brief 2021, doi 10.1016/j.dib.2021.107398
- What: KYPO training logs, one `sandbox-N-useractions.json` per trainee sandbox, JSON lines with `cmd_type`, `sandbox_id`, `timestamp_str` (ISO 8601), `cmd`
- Converted: `python victim/external_data.py svabensky data/raw/svabensky/data.zip --out victim/logs/external/svabensky`; unit = the log file (sandbox numbers repeat across trainings); only `bash-command` records (5,025 `msf-command` lines typed into Metasploit are left out); split at idle gaps > 30 min
- Result: 267 logs, 16,386 shell commands -> **352 sessions** (label `human`); 18 bad records skipped
- Limits: command times only; trainees follow a guided scenario; recorded 2019-2021
