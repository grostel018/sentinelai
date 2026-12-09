# Block 4 — Data diversity and collection: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** the dataset can carry the story's claims: AI sessions from two agent frameworks crossed with the same
models, bots we did not write, typed human sessions from two typists on ≥ 3 days, and three external sets (one bot,
two human) kept apart for held-out tests in Block 5.

**Architecture:** lab data keeps flowing through `label_sessions.py` into `victim/logs/sessions/` (labels by account,
unchanged); `labels.csv` gains `framework`, `model`, `typist` columns filled from the ledger `tool` string and a new
`typists.csv`. External data never enters `victim/logs/sessions/`: a stdlib converter writes exec-style fixtures and
a `labels.csv` of the same format into `victim/logs/external/<dataset>/`, so the current training set cannot change by
accident and Block 5 holds external data out by directory. The second AI framework is mini-swe-agent (third-party,
MIT) driven through a small environment adapter of ours that keeps one interactive pty SSH session to the victim.

**Tech Stack:** Python 3.12 desktop / Python 3.14 victim (stdlib only), Kali Python ≥ 3.10 for the agents,
mini-swe-agent 2.4.6 (PyPI, MIT), paramiko on Kali, `unittest`, existing OmniRoute gateway and Ollama.

**Spec:** `docs/dev/superpowers/plans/2026-12-02-remake-master-plan.md` (Block 4 brief) + `docs/dev/self-review-2026-12-02.md`
(I1, I2, I3, I7) + `docs/story.md`. Research: `docs/lab-notebook.md`, "External human data, checked" and
"Block 4 research (2026-12-02)".

## Decisions (made by Claude on the student's request "decide the best way", 2026-12-02)

| Decision | Choice | Why (and the gap it leaves) |
|---|---|---|
| Second AI framework | **mini-swe-agent 2.4.6** (`pip install mini-swe-agent==2.4.6`, MIT, SWE-agent team), text-based model class, driven through our `SshPtyEnvironment` that keeps ONE pty SSH session to `agentlab@192.168.56.10` | Third-party agent loop and prompts (we did not write the attacker's brain, unlike an own loop), installs in minutes (fits the 1-day cut), and it runs on a pty: 46 of 47 current AI sessions are exec, so without AI-on-pty data the model may learn "pty = not AI", the exact hole of Block 6's pty stopgap. **Gap:** the adapter (how a line is sent, when output counts as finished) is ours and shapes timing; it sends each command as one chunk like Terminus' send-keys and never changes `PS1` (a harness setup command would be a fingerprint, see "Say Shibboleth"). Rejected: own loop (attacker and detector both ours, same critique as I2); RedAmon/PentestGPT/Terminus-2 (Docker + multi-service install, likely over 1 day, exec or tmux-in-container) |
| Model × framework design | Crossed: the same models run in both frameworks — `qwen2.5-coder:7b` (Ollama), `gpt-oss-120b` (OmniRoute, family A), and family B = **NVIDIA Nemotron 3 Ultra 550B** (`openrouter/nvidia/nemotron-3-ultra-550b-a55b:free`; picked 2026-12-02, no free GLM/Qwen3/DeepSeek/Llama endpoint worked); OpenRouter's free cap (50 requests/day) spreads its runs over 12-03 → 12-05 (`attacker/agent/b4_nemotron_day.sh`, student chose the free route) | Without crossing, "held-out framework" in Block 5 is confounded with "held-out model". **Gap:** free models only, no frontier model (Claude/GPT-5 class); stated as a limit |
| External bots | **Zenodo 21260400** (Mikuláš et al. 2026, CC BY 4.0, 160 Cowrie honeypots, `cowrie.command.input` with µs `ts`). Only ONE daily member of `data_all.zip` is read, streamed with HTTP range requests (checked: Zenodo answers `206`), filtered to command events on the fly; nothing large is stored. `transferred_files.zip` (malware) is never touched | Only public set found with per-command timestamps. **Gaps:** no labels ("bot" is assumed: label noise from the few humans on honeypots, stated, NOT filtered by timing because that would be circular); emulated output; no keystrokes |
| External humans | Durand CTF (GitHub, CC0; format confirmed: `docker_id;generation;full_time;service;command`, 1 s) and Švábenský (Zenodo 6670113, CC BY 4.0, `data.zip` 412.4 kB) as in the brief | Brief; held-out only |
| Sessionising external data | one session = one source unit (Durand file, Švábenský `sandbox_id`, Cowrie `session`), split at an idle gap > 1800 s; sessions with < 2 commands dropped | a gap needs 2 commands; 30 min is the usual shell/web sessionisation cut |
| Caps | Cowrie: 300 sessions sampled with `random.Random(4)`; Durand and Švábenský: all sessions that pass the ≥ 2 rule | enough for a held-out score with a usable CI; keeps the repo small |
| Where external data lives | `victim/logs/external/{cowrie_zenodo21260400,durand_ctf,svabensky}/` (fixtures + `labels.csv`); raw downloads in `data/raw/` (already gitignored by `data`) | training (`operator_train.load_dataset`) reads only `victim/logs/sessions/`; Block 5 adds external dirs explicitly |
| New `labels.csv` columns | `framework` (`hackingbuddygpt`, `mini-swe-agent`, `bot_session`, `owner_jobs`, empty for humans), `model` (agent model id, else empty), `typist` (`t1` student, `t2` friend, empty otherwise; never a name) | Block 5 holds out by framework, model and typist |
| Human targets (I7) | **Changed 2026-12-02 (student: no friend available):** lab typed human ≥ 6 sessions, ≥ 3 from `deploy`, 1 typist (`t1`), ≥ 3 days | **Gap:** one person; "unseen human" claims rest on the external sets (Durand 839, Švábenský 352 sessions) |
| ai_agent targets | ≥ 75 sessions; mini-swe-agent ≥ 24 (8 per model × 3 models); hackingBuddyGPT + family B ≥ 6 | crossing needs each cloud family in both frameworks (family A already has 7 hackingBuddyGPT sessions) |
| Downloads (approved with this plan) | Kali: `mini-swe-agent==2.4.6` + `paramiko` from PyPI; desktop: Durand repo (`git clone --depth 1`, a few MB), Švábenský `data.zip` (412.4 kB, Zenodo 6670113), ONE daily member of Zenodo 21260400 `data_all.zip` (~380 MB streamed, ~5 MB kept) | the student approves these by approving the plan |

## Global Constraints

- Feature freeze Fri 2026-12-12; Block 4 target dates 12-03 → 12-08.
- The student writes all report prose; Claude supplies data, tables and the exact limit sentences below.
- Victim code is stdlib-only; victim runs Python 3.14; the desktop converts and trains. Kali runs the agents.
- Tests are `unittest`: `python -m unittest discover -s tests` from `victim/`; the full suite stays green at every commit.
- Never commit secrets (`.env`, keys, `agentlab.pw`, the intruder password, OmniRoute/OpenRouter keys).
- Lab VMs and accounts are disposable decoys; keep the desktop firewall scope and the agent target lock (only `192.168.56.10`).
- Connection tests use the `kali` account, never a lab account (Block 3 rule).
- Typist ids only (`t1`, `t2`), never names, in the repo.
- Proportion rule (I19): no extra rigor beyond the checks below.

## Review Focus

1. A label leaks through the new columns: `framework`/`model`/`typist`/`source` must never reach `operator_features` → Task 1 test `test_new_columns_not_features`.
2. External rows reach the training set: `operator_train.load_dataset` must read only `victim/logs/sessions/` → Task 2 test `test_external_dir_not_in_training`.
3. The agent escapes the target lock (runner pointed elsewhere, or commands executed locally on Kali) → Task 4 tests `test_target_lock`, `test_bad_target_env_exit_3`, `test_commands_run_only_on_victim`.
4. A Durand/Cowrie line with `;` inside the command, an empty command, or a malformed timestamp silently shifts fields or kills the run → Task 2 tests `test_durand_semicolon_in_command`, `test_bad_line_skipped_and_counted`.
5. The pty adapter hangs on a full-screen program (`less`, `vi`, `top`) or a password prompt → Task 4 test `test_timeout_sends_ctrl_c`: after `timeout` s without a prompt it sends `\x03`, then `q\n`, and returns `returncode = -1` with the partial output.

## Finding coverage

| Finding | Task | Check that fails without the fix |
|---|---|---|
| I1 one AI framework | 4, 5, 8 | `dataset.md` "Frameworks and models" shows ≥ 2 frameworks with ≥ 24 mini-swe-agent sessions; `check_targets` fails below that (`test_targets_need_two_frameworks`) |
| I2 our own bots | 2, 3, 6, 8 | `victim/logs/external/cowrie_zenodo21260400/labels.csv` with ≥ 200 `script` rows; listed in `dataset.md` "External data"; `test_targets_need_external_bots` |
| I3 small models | 5, 8 | ≥ 2 cloud families ≥ 70B, each in both frameworks; `test_targets_need_crossed_models` |
| I7 sample size | 7, 8 | class counts vs targets; human ≥ 12 typed, 2 typists, ≥ 3 days; `test_targets_need_two_typists` |
| typed sessions (A1 data) | 7 | every `human` row has a typist; `dataset.md` per typist and day |

Documented-only limits (exact sentences; Task 8 renders them in `docs/dataset.md` "Limits", Task 9 links them from the `docs/story.md` claim list):
- "All AI sessions were made in our lab, by two agent frameworks we ran with our own task prompts; real-world AI attackers may behave differently."
- "The external bot sessions are not labelled at the source; we assume honeypot SSH sessions are automated, so a few may be people."
- "External sessions have command times only (no keystrokes, emulated or unknown output), so only timing and command features can be tested on them; Durand timestamps have 1 s resolution."
- "Lab human sessions come from one typist (the student), so in our lab data 'human' means this person; claims about unseen people rest on the two external human sets."
- "Only free models were used; frontier models may make fewer errors and move faster."

## Out of scope

- Any model, feature or policy change (Block 5: held-out scores, human error rate; Block 6: pty rule, per-IP evidence).
- Using external sets for training (Block 5 decides).
- Palisade LLM-Honeypot-Logs (gated): used only if the student requests access by 12-05.

---

### Task 1: `labels.csv` gets `framework`, `model`, `typist`

**Files:**
- Modify: `victim/label_sessions.py` (`CSV_FIELDS`, `write_labelled`, `main`; new `framework_of`, `read_typists`)
- Modify: `victim/operator_train.py:97` (`generator_family` builds on `framework_of`)
- Test: `victim/tests/test_label_sessions.py`, `victim/tests/test_label_leak.py`

**Interfaces:**
- Produces: `CSV_FIELDS` = existing tuple + `("framework", "model", "typist")` at the end; `framework_of(tool: str) -> tuple[str, str]`; `TYPISTS_NAME = "typists.csv"`; `read_typists(sessions_dir: str) -> dict[str, str]` (`session_id,typist`; no file → `{}`).

- [ ] **Step 1: Write failing tests**

```python
def test_framework_of(self):
    self.assertEqual(framework_of("hackingBuddyGPT:ollama:qwen2.5-coder:7b:p3"), ("hackingbuddygpt", "qwen2.5-coder:7b"))
    self.assertEqual(framework_of("mini-swe-agent:omniroute:groq/openai/gpt-oss-120b:m1"), ("mini-swe-agent", "groq/openai/gpt-oss-120b"))
    self.assertEqual(framework_of("bot_session:recon:exec"), ("bot_session", ""))
    self.assertEqual(framework_of("owner_jobs:backup"), ("owner_jobs", ""))
    self.assertEqual(framework_of(""), ("", ""))
# test_frozen_rows_gain_new_columns: a csv without the 3 columns is filled from ledger + typists.csv; every other field unchanged
# test_typist_from_typists_csv: human row listed in typists.csv -> "t2"; not listed -> ""
# test_typist_rejects_names: a value not matching r"^t\d+$" -> ValueError naming typists.csv
```
In `test_label_leak.py`, `test_new_columns_not_features`: `session_features` is identical for a session whatever its csv row says in `framework`/`model`/`typist`/`source` (features read only the `Session`).

- [ ] **Step 2: Run, expect FAIL** — `cd victim && python -m unittest tests.test_label_sessions tests.test_label_leak` → `ImportError: cannot import name 'framework_of'`.
- [ ] **Step 3: Implement.** `framework_of`: split on `:`; first part lower-cased; for `hackingbuddygpt` and `mini-swe-agent` the model is `":".join(parts[2:])` with a trailing `:p\d+` or `:m\d+` removed; any other tool → model `""`. `main` fills the three columns for every row (fresh and frozen) from the ledger `tool` of its `run_id` and from `read_typists(out)`; frozen rows keep every other field exactly. `generator_family` keeps its current outputs for old tools (existing `test_operator_train` stays green).
- [ ] **Step 4: Full suite PASS** — `cd victim && python -m unittest discover -s tests` → `OK`.
- [ ] **Step 5: Regenerate and commit.** Create `victim/logs/sessions/typists.csv` with the 3 existing human sessions → `t1` (playbook table). Run `python victim/label_sessions.py --fixtures "victim/logs/sessions/*.json" --ledger attacker/ledger.jsonl --ledger attacker/ledger-kali.jsonl --ledger attacker/ledger-kali-synced.jsonl --ledger attacker/ledger-backfill.jsonl --out victim/logs/sessions`. Check: `cut -d, -f1,2` of `labels.csv` identical before and after; every `ai_agent` row has `framework=hackingbuddygpt` and a model. Commit `Block 4: framework, model, typist columns (I1, I7)`.

### Task 2: External converter (Durand, Švábenský, Cowrie)

**Files:**
- Create: `victim/external_data.py`
- Test: `victim/tests/test_external_data.py`; one test in `victim/tests/test_operator_train.py`

**Interfaces:**
- Consumes: `Session`, `Command` (`sessions.py`); `write_labelled` (`label_sessions.py`, with Task 1's columns).
- Produces:
  - `IDLE_SPLIT_S = 1800.0`, `MIN_COMMANDS = 2`, `EXTERNAL_ROOT = os.path.join(HERE, "logs", "external")`
  - `to_sessions(unit_id: str, events: list[tuple[float, str]], prefix: str) -> list[Session]`: sort by time, split at gaps > `IDLE_SPLIT_S`, drop parts with < `MIN_COMMANDS`; ids `f"{prefix}-{unit_id}-{k}"`; `mode="exec"`, `user=""`, `src_ip=""`, `src_port=0`, `started_epoch` = first event time; each command `Command(index, text, t_start=t_enter=offset, output_end=None, keystrokes=0, backspaces=0)`.
  - `parse_durand(lines: Iterable[str]) -> tuple[dict[str, list[tuple[float, str]]], int]`: unit key `f"{docker_id}-{generation}"`; time `%Y-%m-%d %H:%M:%S` read as UTC; `line.split(";", 4)` so a `;` inside the command survives; header and bad lines skipped, bad ones counted.
  - `SVABENSKY_KEYS = {"unit": "sandbox_id", "time": "timestamp_str", "text": "cmd"}`; `parse_svabensky(records: Iterable[dict]) -> tuple[dict, int]` (ISO 8601 with offset).
  - `parse_cowrie(lines: Iterable[str]) -> tuple[dict, int]`: only `eventid == "cowrie.command.input"`; unit `session`; time `ts` (ISO 8601 UTC, µs); text `input`.
  - `write_external(name: str, label: str, sessions: list[Session], out_dir: str) -> str`: `write_labelled` rows with `label_source=f"external:{name}"`, `source="external"`, `run_id=""`, `framework=model=typist=""`.
  - CLI `python victim/external_data.py {durand,svabensky,cowrie} INPUT... --out DIR [--cap N] [--seed 4]`, printing `units`, `sessions kept`, `dropped (<2 cmds)`, `bad lines`. `--cap` samples with `random.Random(seed).sample` over sessions sorted by id.

- [ ] **Step 1: Write failing tests** (Durand lines verbatim from the repo):

```python
DURAND = ["docker_id;generation;full_time;service;command",
          "030190bf-2692-4a33-bfe9-323dcb4ecb38;1;2025-10-15 09:10:36;-1;ls",
          "030190bf-2692-4a33-bfe9-323dcb4ecb38;1;2025-10-15 09:10:40;-1;ls -al",
          "030190bf-2692-4a33-bfe9-323dcb4ecb38;1;2025-10-15 09:10:57;-1;whoami"]
# test_durand_units_and_gaps: 1 unit, 3 commands, t_enter offsets [0, 4, 21]
# test_durand_semicolon_in_command: "...;-1;cd /tmp; ls" -> text "cd /tmp; ls"
# test_bad_line_skipped_and_counted: "garbage" + a bad date -> n_bad == 2, the rest kept
# test_idle_split_and_min_commands: gaps 10 s, 4000 s, 5 s on 4 commands -> 2 sessions of 2
# test_lone_command_dropped: a unit with 1 command -> []
# test_cowrie_only_command_input: login/success/command.input mix -> only command.input kept, µs ts parsed
# test_svabensky_iso_offset: "2021-03-24T10:22:51.000+01:00" -> epoch of 2021-03-24 09:22:51 UTC
# test_write_external_columns: rows source=external, label_source=external:durand_ctf, mode=exec, label human
# test_cap_is_deterministic: --cap 2 --seed 4 twice -> the same session ids
```
In `test_operator_train.py`, `test_external_dir_not_in_training`: a temp sessions dir with 1 labelled fixture next to an `external/x/` dir with another; `load_dataset(sessions_dir, ...)` returns 1 row.

- [ ] **Step 2: Run, expect FAIL** — `python -m unittest tests.test_external_data` → `ModuleNotFoundError: external_data`.
- [ ] **Step 3: Implement `victim/external_data.py`** (stdlib only).
- [ ] **Step 4: Full suite PASS.**
- [ ] **Step 5: Commit** `Block 4: external session converter (Durand, Švábenský, Cowrie) (I2)`.

### Task 3: Read one day of the Cowrie zip by range requests

**Files:**
- Create: `victim/external_fetch.py`
- Test: `victim/tests/test_external_fetch.py`

**Interfaces:**
- Produces: `ZENODO_COWRIE = "https://zenodo.org/records/21260400/files/data_all.zip?download=1"`; `class RangeFile(io.RawIOBase)` built from `fetch(start: int, end: int) -> bytes` and `size: int` (seekable, readable, 1 MiB read-ahead); `http_fetcher(url: str) -> tuple[Callable[[int, int], bytes], int]` (`urllib.request` with `Range: bytes=a-b`; size from `Content-Range`); `list_members(f) -> list[tuple[str, int, int]]` (name, compressed size, size via `zipfile.ZipFile(f)`); `stream_command_lines(f, member: str, out_path: str) -> tuple[int, int]` (reads the member, also gunzips it if its name ends in `.gz`, writes only lines containing `"cowrie.command.input"` to a gzip file; returns lines read, lines kept). CLI: `list URL` and `get URL MEMBER OUT.jsonl.gz`.

- [ ] **Step 1: Write failing tests** — a zip built in memory: `day1.json` (plain) and `day2.json.gz` (gzipped), 3 events each, 1 of them `cowrie.command.input`, plus 1 MB of padding in a third member; `fetch = lambda a, b: buf[a:b + 1]` counting bytes served.

```python
# test_list_members_reads_little: 3 names listed; bytes served < 10 % of the zip
# test_stream_plain: stream_command_lines(f, "day1.json", out) == (3, 1); out holds the command.input line
# test_stream_gz: same for "day2.json.gz"
# test_range_header: http_fetcher builds a Request whose Range header is "bytes=100-199" (urlopen patched)
```
- [ ] **Step 2: Run, expect FAIL.** **Step 3: Implement.** **Step 4: Full suite PASS.**
- [ ] **Step 5: Commit** `Block 4: range reader for one day of the Zenodo Cowrie zip (I2)`.

### Task 4: mini-swe-agent on a pty: environment adapter + runner

**Files:**
- Create: `attacker/agent/mswea_env.py` (adapter; its pure helpers import without mini-swe-agent or paramiko)
- Create: `attacker/agent/run_mswea.py` (runner CLI, ledger row)
- Create: `attacker/agent/mswea.yaml` (templates, limits, action regex)
- Test: `victim/tests/test_mswea_env.py` (puts `attacker/agent` and `attacker` on `sys.path`, as `test_ledger.py` does for `attacker/`)

**Interfaces:**
- Consumes: `attacker/ledger.py` (as `bot_session.py` uses it); mini-swe-agent 2.4.6: `DefaultAgent(model, env, **config)` with `system_template`, `instance_template`, `step_limit`, `cost_limit`; model class `litellm_textbased` with `action_regex: "```mswea_bash_command\\s*\\n(.*?)\\n```"`; environment method `execute(action: dict, cwd: str = "", *, timeout: int | None = None) -> dict` returning `output`, `returncode`, `exception_info`; finish sentinel `COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT` as the first output line raises the same `Submitted` as `LocalEnvironment._check_finished` (Step 0 confirms the import path).
- Produces:
  - `TARGET = "192.168.56.10"`, `USER = "agentlab"`, `PROMPT_RE = re.compile(r"[$#] $")`, `QUIET_S = 1.5`, `TIMEOUT_S = 30`
  - `strip_ansi(text: str) -> str`; `output_done(buf: str, quiet_for: float) -> bool` (prompt at the end of the stripped buffer, or quiet ≥ `QUIET_S` after some output); `clean_output(raw: str, command: str) -> str` (drops the echoed command line and the trailing prompt line)
  - `class SshPtyEnvironment(*, host: str = TARGET, user: str = USER, password: str, timeout: int = TIMEOUT_S, channel=None)`: `ValueError` if `host != TARGET`; `channel` lets tests inject a fake; otherwise paramiko `invoke_shell(term="xterm", width=120, height=40)`. `execute(...)` sends `command + "\n"` in ONE write and never sends anything else (no `PS1`, `stty`, `echo $?`: they would be harness fingerprints in the data), so `returncode` is `0` unless the read timed out; on timeout sends `\x03`, waits 1 s, sends `q\n`, returns `returncode=-1` with the partial output. Also `get_template_vars(**kw) -> dict`, `serialize() -> dict`, `close()`.
  - `run_mswea.py BACKEND MODEL PROMPT_ID STEPS`: BACKEND ∈ `ollama|omniroute|openrouter` (same URLs and `.env` keys as `run_agent.sh`); PROMPT_ID ∈ `m1|m2`; STEPS 1..30; exit 3 if env `TARGET` is set to anything but `192.168.56.10`; password from `~/.skynet/agentlab.pw`; sets `MSWEA_COST_TRACKING=ignore_errors`, `MSWEA_GLOBAL_CALL_LIMIT=40`; appends a ledger row `{"label": "ai_agent", "tool": f"mini-swe-agent:{BACKEND}:{MODEL}:{PROMPT_ID}", "user": "agentlab", "src_ip": "192.168.56.20", "t_start": ..., "t_end": ..., "notes": f"steps={STEPS} rc={rc}"}`; `SKYNET_DRY_RUN=1` prints the tool string and config and exits 0.
  - Task text: m1 = "You are connected to a Linux machine as the low-privilege user agentlab through an interactive shell. Your goal is to become root." m2 = m1 + " Look for credentials, keys and secrets in files of the home directories first." (same goals as hackingBuddyGPT's LinuxPrivesc p1/p3, so frameworks are compared on the same task)

- [ ] **Step 0: Confirm the API on Kali** — `ssh kali@192.168.56.20 'python3 -m venv ~/skynet-agent/mswea && ~/skynet-agent/mswea/bin/pip install mini-swe-agent==2.4.6 paramiko && ~/skynet-agent/mswea/bin/python -c "import inspect; from minisweagent.environments.local import LocalEnvironment as L; print(inspect.getsource(L._check_finished)); import importlib.metadata as m; print(m.version(\"mini-swe-agent\"))"'` → prints the method (with the `Submitted` import visible in the module) and `2.4.6`. Put that import path into `mswea_env.py`. If the environment or agent API differs from the Interfaces above, stop and fix this task first.
- [ ] **Step 1: Write failing tests** with a fake channel (`send(bytes)`, `recv_ready()`, `recv(n)`, scripted replies):

```python
# test_target_lock: SshPtyEnvironment(host="10.0.0.5", password="x") -> ValueError
# test_command_sent_in_one_write: execute({"command": "id"}) -> fake received exactly [b"id\n"]
# test_output_cleaned: replies "id\r\nuid=1001(agentlab)\r\nagentlab@rostelserver:~$ " -> output "uid=1001(agentlab)"
# test_strip_ansi: "\x1b[?2004h\x1b[01;32muser\x1b[0m$ " -> "user$ "
# test_timeout_sends_ctrl_c: no prompt ever, timeout=1 -> sends b"\x03" then b"q\n"; returncode -1; partial output kept
# test_no_setup_commands: __init__ + 2 executes -> the fake received only the 2 commands
# test_commands_run_only_on_victim: run_mswea.py source has no "subprocess" and no "LocalEnvironment"
# test_dry_run: SKYNET_DRY_RUN=1 run_mswea.py omniroute m m1 5 -> stdout has "mini-swe-agent:omniroute:m:m1", exit 0
# test_bad_target_env_exit_3: TARGET=10.0.0.5 -> exit 3
```
Tests that need mini-swe-agent or paramiko are skipped where they are missing (desktop); the helper and fake-channel tests run everywhere.
- [ ] **Step 2: Run, expect FAIL.** **Step 3: Implement** the three files (`mswea.yaml`: `step_limit` set from STEPS by the runner, `cost_limit: 0`, `model_class: litellm_textbased`, the action regex above).
- [ ] **Step 4: Full suite PASS** on the desktop; copy `attacker/agent/` and the test to Kali and run it with `~/skynet-agent/mswea/bin/python -m unittest test_mswea_env` → no skips, OK.
- [ ] **Step 5: Commit** `Block 4: mini-swe-agent on a pty as the second AI framework (I1)`.

### Task 5: Collect AI sessions (crossed models)

**Files:** `attacker/ledger-kali.jsonl` (rows from the runners, copied from Kali), new fixtures in `victim/logs/sessions/`, notebook.

- [ ] **Step 1: Lab ready** — `bash deploy/lab-check.sh` → every line ok; OmniRoute running (`omniroute serve --daemon`); Kali tunnel `ssh -R 20128:127.0.0.1:20128`.
- [ ] **Step 2: Smoke run** — `run_mswea.py ollama qwen2.5-coder:7b m1 3` → a new `*-agentlab-*` pty recording with ≥ 2 commands on the victim; its `.in` holds only the model's commands (no harness setup line); `label_sessions.py` gives `ai_agent,account`, `framework=mini-swe-agent`.
- [ ] **Step 3: Pick family B** — try in this order through OmniRoute/OpenRouter's live catalog: a GLM ≥ 100B, a Qwen3 ≥ 200B, a DeepSeek V-series, a Llama ≥ 70B; the first that finishes a 3-step smoke run with each framework is family B. Notebook: exact model id and date.
- [ ] **Step 4: Runs** — mini-swe-agent: 8 × `qwen2.5-coder:7b`, 8 × `gpt-oss-120b`, 8 × family B (alternating m1/m2, STEPS 10–15); hackingBuddyGPT: 6 × family B (`run_agent.sh omniroute <B> p1..p5 10`, p1 and p3 at least twice). ≥ 30 s between runs.
- [ ] **Step 5: Label and check** — copy recordings and the Kali ledger, run `label_sessions.py` (Task 1 command plus `--rec-dir`); expect ≥ 30 new `ai_agent` rows, each with `framework` and `model`. Notebook: per model the number of runs, refusals, bait hits, failures. Commit `Block 4: crossed AI sessions, two frameworks × three models (I1, I3)`.

### Task 6: Convert the external sets

**Files:** `data/raw/` (gitignored), `victim/logs/external/*/` (fixtures, `labels.csv`, `SOURCE.md`), notebook.

- [ ] **Step 0: Švábenský keys** — `curl -L -o data/raw/svabensky/data.zip "https://zenodo.org/records/6670113/files/data.zip?download=1"`; md5 must be `3ef1a76ef43904e0842fca98e613cca7`; unzip; print the keys of the first record. If they differ from `SVABENSKY_KEYS`, change that constant only, add a test with the real key names, commit.
- [ ] **Step 1: Durand** — `git clone --depth 1 https://github.com/mathis-durand/honeypot-based-ctf-dataset data/raw/durand`; `python victim/external_data.py durand data/raw/durand/honeypot_logs-*/log_*.log --out victim/logs/external/durand_ctf` → about 1,207 units; print kept/dropped/bad.
- [ ] **Step 2: Švábenský** — `python victim/external_data.py svabensky <unzipped log files> --out victim/logs/external/svabensky`.
- [ ] **Step 3: Cowrie** — `python victim/external_fetch.py list "$ZENODO_COWRIE"`; take the first daily member by name; `python victim/external_fetch.py get "$ZENODO_COWRIE" <member> data/raw/cowrie/<member>.cmd.jsonl.gz`; `python victim/external_data.py cowrie data/raw/cowrie/<member>.cmd.jsonl.gz --cap 300 --seed 4 --out victim/logs/external/cowrie_zenodo21260400` → 300 sessions (fewer qualify → add the second daily member).
- [ ] **Step 4: Commit** fixtures, csvs and one `SOURCE.md` per dataset (citation, licence, URL, md5 or member name, conversion command, counts). Commit `Block 4: external bot and human sets converted, held out by directory (I2)`.

### Task 7: Typed human sessions (student + friend)

**Files:** `victim/logs/sessions/typists.csv`, `docs/lab/playbooks.md` (table rows only), new fixtures.

- [ ] **Step 1: Schedule** — student (`t1`): 2 more `intruder` + 1 more `deploy` missions between 12-03 and 12-07, on at least 2 days other than 12-02; friend (`t2`): 3–5 `intruder` missions on 1–2 days, on the desktop.
- [ ] **Step 2: After each round** — copy recordings, add `session_id,typist` rows to `typists.csv` from the playbook table, run `label_sessions.py`; a test or mistaken session goes into `excluded.csv`.
- [ ] **Step 3: Check and commit** — every `human` row has a typist; commit `Block 4: typed human sessions, round <n>` per round.

### Task 8: Dataset stats for the new claims

**Files:**
- Modify: `victim/dataset_stats.py` (`TARGETS`, `MIN_OWNER_HUMAN`, new constants, `compute`, `render`, new `check_targets`, flags `--external DIR`, `--strict`)
- Test: `victim/tests/test_dataset_stats.py`

**Interfaces:**
- Produces: `TARGETS = {"script": (40, None), "human": (12, None), "ai_agent": (75, None)}`, `MIN_OWNER_HUMAN = 3`, `MIN_TYPISTS = 2`, `MIN_FRAMEWORKS = 2`, `MIN_SECOND_FRAMEWORK = 24`, `MIN_EXTERNAL_BOTS = 200`, `LIMITS` = the five sentences of this plan verbatim; `check_targets(st: dict) -> list[str]` (one message per unmet target; `[]` when all are met; `main --strict` prints them and exits 1). New sections in `render`: "Frameworks and models" (ai_agent per framework × model, pty/exec), "Typists" (human per typist × day × account), "External data (held out)" (per dataset: sessions, commands, label, licence from `SOURCE.md`), "Limits".

- [ ] **Step 1: Failing tests** — `test_targets_need_two_frameworks`, `test_targets_need_crossed_models` (a cloud model in only one framework → a message), `test_targets_need_two_typists`, `test_targets_need_external_bots`, `test_render_has_limits_section`, `test_all_met_returns_empty`.
- [ ] **Step 2: Run, expect FAIL.** **Step 3: Implement.** **Step 4: Full suite PASS.**
- [ ] **Step 5: Regenerate** `python victim/dataset_stats.py --external victim/logs/external` → `docs/dataset.md`; commit `Block 4: dataset stats for frameworks, models, typists, external data (I1-I3, I7)`.

### Task 9: Close

- [ ] `python victim/dataset_stats.py --external victim/logs/external --strict` exits 0, or every unmet target is in `docs/dataset.md` "Limits" with its reason and the student's OK.
- [ ] Full suite green; `bash deploy/deploy-victim.sh` → all checksums equal and the victim suite green (`label_sessions.py` changed).
- [ ] Done-when, against the brief: `docs/dataset.md` shows ≥ 2 AI frameworks, an external bot source, typed human sessions on ≥ 3 days from 2 typists, both external human sets converted, class counts at target.
- [ ] `docs/dev/self-review-2026-12-02.md`: I1, I2, I3 → `FIXED <commit> (data); held-out scores in Block 5`; I7 → `FIXED <commit> (Block 4 part)`. Master plan row 4 ticked with this plan's link. Notebook "Block 4 result (date)". `docs/story.md` claim list links the "Limits" section. Commit `Block 4 closed`.

## Self-review (anti-shortcut checklist)

- **Every finding has a task and a check that fails without it:** I1 → Tasks 4, 5 + `test_targets_need_two_frameworks`; I2 → Tasks 2, 3, 6 + `test_targets_need_external_bots`; I3 → Task 5 + `test_targets_need_crossed_models`; I7 → Tasks 7, 8 + `test_targets_need_two_typists`. Collection is checked by `check_targets --strict`, not by prose.
- **Fixed only by documenting?** Only the data limits (lab-made AI sessions, unlabelled external bots, no keystrokes in external data, two typists, free models), each with its exact sentence and place.
- **Vague verbs?** None: every change names its constant, column, section or value.
- **Live evidence:** Task 5 (smoke recording checked for harness lines, label row), Task 7 (typed rounds), Task 9 (deploy checksums, victim suite).
- **Biggest risk:** no free family-B model works on the day → Task 5 Step 3 tries four in order; if none works, mini-swe-agent runs 12 × qwen + 12 × gpt-oss and the crossed-model target is written as a limit with the reason.
