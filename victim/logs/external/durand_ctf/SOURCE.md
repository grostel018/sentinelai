# Durand et al. honeypot-based CTF dataset (held-out humans)

- Source: https://github.com/mathis-durand/honeypot-based-ctf-dataset (folder `honeypot_logs-2025-10-23-09-36-00`), licence **CC0-1.0**
- What: commands typed by human ethical hackers attacking honeypots during a CTF; one `log_<docker_id>_<generation>.log` per container run, lines `docker_id;generation;full_time;service;command`, times at 1 s resolution (read as UTC)
- Converted: `python victim/external_data.py durand "data/raw/durand/honeypot_logs-*/log_*.log" --out victim/logs/external/durand_ctf` (clone of 2026-12-02, `git clone --depth 1`)
- Result: 1,205 units -> **839 sessions** (label `human`, exec-style); 369 units had no 2-command part; 128 bad lines skipped (multi-line scripts pasted by participants broke the field layout in the source)
- Limits: command times only (no keystrokes, no output); 1 s resolution blurs gaps under 1 s; the CTF environment differs from our victim
