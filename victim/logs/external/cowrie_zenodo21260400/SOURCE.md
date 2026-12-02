# Cowrie SSH honeypot logs, 160 instances (held-out bots)

- Source: Zenodo record 21260400, Mikuláš, Krajčík, Helebrandt, Kotuliak (STU Bratislava), 2026, licence **CC BY 4.0**; descriptor doi 10.1038/s41597-026-08668-0
- What was read: ONE daily member, `../logs_by_day/2025-06-27.json.gz` of `data_all.zip` (19.4 GB), streamed with HTTP range requests by `victim/external_fetch.py get`; 1,698,736 events read, 68,834 `cowrie.command.input` kept (`data/raw/cowrie/2025-06-27.cmd.jsonl.gz`, 4.6 MB, not committed). `transferred_files.zip` (malware) was never touched
- Converted: `python victim/external_data.py cowrie data/raw/cowrie/2025-06-27.cmd.jsonl.gz --cap 300 --seed 4 --out victim/logs/external/cowrie_zenodo21260400`; time from `ts` (µs, read as UTC); unit = Cowrie `session`
- Result: 55,225 sessions with a command -> 2,235 with >= 2 commands -> **300 sampled** (seed 4), label `script`
- Limits: NOT labelled at the source: "bot" is our assumption (almost all honeypot SSH traffic is automated; a few sessions may be people), and we did not filter by speed (that would be circular). Cowrie's shell is emulated, so gaps include the honeypot's response time; no keystrokes; source IPs anonymised
