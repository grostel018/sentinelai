# Block 1 — Lab Foundation and Deployment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** one command deploys exactly the tested code + model to the victim and proves it; typed sessions are recorded live; one command tells whether the lab is ready; desktop dependencies are pinned; known-good snapshots exist.

**Architecture:** thin Git Bash entry scripts (`deploy/deploy-victim.sh`, `deploy/lab-check.sh`) hand their logic to stdlib-only Python helpers (`deploy/manifest.py`, `deploy/lab_check.py`) so the comparison and pass/fail rules are `unittest`-tested like the rest of the repo. The deploy ships `git ls-files -- victim deploy requirements.txt` (now including `victim/model/operator.json`) by tar over ssh into `~/sentinelai.new`, compares SHA-256 manifests computed on both sides, runs the victim suite there, and only then swaps it to `~/sentinelai`.

**Tech Stack:** Git Bash (desktop), OpenSSH, tar, Python 3.12 (desktop) / 3.14 stdlib (victim), util-linux `script` 2.41.3, VirtualBox 7.2.12 (`D:\oracle virtualbox\VBoxManage.exe`).

**Spec:** `docs/dev/superpowers/plans/2026-12-02-remake-master-plan.md` (Block 1 brief) + `docs/dev/self-review-2026-12-02.md` (A2, A3, I20, I21). Research: `docs/lab-notebook.md`, "Block 1 research (2026-12-02)".

## Decisions (settled with the user, 2026-12-02)

| Decision | Choice | Why |
|---|---|---|
| Victim target path | `/home/kali/sentinelai` (`~/sentinelai`), a plain directory (not a git clone) with `DEPLOYED.txt` | no sudo needed; one path for every later block |
| Old copies | delete `~/sentinel-scratch` and the stale clone `~/sentinelai` (48c292a); `~/sentinel.db` stays | two stale copies is how A2 happened |
| Model in git | commit `victim/model/operator.json`; keep `*.joblib` ignored | deploy can prove the model = a commit; graders get the model the results describe. The `.joblib` is not shipped: the victim has no sklearn, so `sentinel.py` already switches that scorer off there |
| Desktop script language | Git Bash `.sh` wrappers + stdlib Python helpers; `deploy/deploy.ps1` deleted | testable with `unittest`; `tar`/`ssh`/`sha256sum` on both sides |
| Swap | copy to `~/sentinelai.new`, verify, test, then `mv -T`; no release history | proportion rule; `rename(2)` swap per research |
| Snapshot name | `block1-known-good-2026-12-03` on both VMs, taken powered off | live snapshots hang on VirtualBox 7.2.12 (notebook 2026-10) |
| nft table | not made persistent; lab check requires it only while sentinel runs | `reconcile.py` recreates it at sentinel start; blocks are 120 s timeouts |

## Finding coverage

| Finding | Task | Check that fails without the fix |
|---|---|---|
| A2 live path never deployed | 1, 2, 3 | `test_manifest` (changed/missing/extra/CRLF detected, non-zero exit); live: deploy prints all `equal`, victim suite OK, `DEPLOYED.txt` commit = HEAD; lab-check `deployed` line |
| A3 `script` without `-f` | 4 | `PtyModeTest.test_typed_session_files_grow_before_exit` (victim) fails on the current wrapper; live mid-session sizes > 0 from a real `ssh -tt`; lab-check `capture` md5 line |
| I20 no pinned requirements | 5 | `test_requirements` (file missing → fail; unpinned third-party import → fail; installed version ≠ pin → fail) |
| I21 lab breaks on every start | 6, 7 | `test_lab_check` (each rule's FAIL case); live: lab-check from a cold start after snapshot restore, all OK |

Nothing here is "fixed by documenting".

## Global Constraints

- Victim code is stdlib-only; `deploy/manifest.py` runs on the victim (Python 3.14) and the desktop (3.12), so stdlib only and no 3.13+-only syntax.
- Tests are `unittest`: `python -m unittest discover -s tests` from `victim/`; full suite green at every commit (desktop 336 OK / 21 skipped at start).
- Never commit secrets (`.env`, keys, `agentlab.pw`).
- Lab VMs are disposable: no hardening. Victim `kali@192.168.56.10`, Kali `kali@192.168.56.20`, desktop `192.168.56.1`.
- Defaults overridable by env: `VICTIM` (default `kali@192.168.56.10`), `KALI` (default `kali@192.168.56.20`), `VBOXMANAGE` (default `/d/oracle virtualbox/VBoxManage.exe`).

## Review Focus

1. **Deploy while sentinel runs on the victim** → deploy stops it via `sentinelctl.sh stop` before the swap and prints how to restart; it never leaves a half-swapped directory. Test: Task 3 Step 1–2 (sentinel started first).
2. **Victim tests fail during deploy** → no swap; `~/sentinelai` stays the previous good copy; exit non-zero. Test: Task 4 Step 2 (the failing `-f` test is deployed first and must abort the swap).
3. **Deploy from a dirty tree** → allowed, but `DEPLOYED.txt` says `dirty=yes` and lab-check's `deployed` line FAILs. Test: `test_deployed_check_dirty_fails`.
4. **A VM is off or SSH hangs** → lab-check prints FAIL for that line within ~15 s (ConnectTimeout 5, BatchMode) and still prints the remaining checks. Test: `test_main_reports_every_check_when_ssh_fails` + Task 6 Step 5.
5. **Clock skew after snapshot restore** → lab-check measures it (not "synchronized: yes") and prints the fix command. Test: `test_skew_check_fails_over_limit` + Task 7 cold start.

---

### Task 1: Manifest helper and model in git

**Files:**
- Create: `deploy/manifest.py`
- Modify: `.gitignore` (line `victim/model/` → `victim/model/*.joblib`)
- Add to git: `victim/model/operator.json`
- Test: `victim/tests/test_manifest.py` (imports `deploy/manifest.py` via `sys.path.insert(0, <repo>/deploy)`)

**Interfaces:**
- Produces:
  - `build_manifest(root: str, paths: list[str]) -> dict[str, str]` — relative posix path → sha256 hex; missing file raises `FileNotFoundError`.
  - `compare(local: dict[str, str], remote: dict[str, str]) -> list[tuple[str, str]]` — sorted `(path, status)`, status in `equal|changed|missing|extra` (`missing` = in local not remote).
  - `find_crlf(root: str, paths: list[str]) -> list[str]` — paths ending `.sh`, named `record-shell`, or whose first line starts `#!`, that contain `b"\r"`.
  - CLI: `python3 deploy/manifest.py hash <root>` (paths one per line on stdin) → JSON object on stdout; `python3 deploy/manifest.py compare <local.json> <remote.json>` → one line per file `<status> <path>` and a last line `N files: E equal, C changed, M missing, X extra`, exit 1 unless all equal; `python3 deploy/manifest.py crlf <root>` (paths on stdin) → offending paths, exit 1 if any.

- [ ] **Step 1: Write failing tests** in `test_manifest.py`: `test_hash_is_sha256_of_bytes` (file `b"abc"` → `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`), `test_compare_statuses` (local `{a:1,b:2,c:3}`, remote `{a:1,b:9,d:4}` → `[("a","equal"),("b","changed"),("c","missing"),("d","extra")]`), `test_cli_compare_exit_1_on_difference` and `test_cli_compare_exit_0_when_equal` (subprocess, `sys.executable`), `test_find_crlf_flags_shell_scripts_only` (`x.sh` with `\r\n` flagged; `data.txt` with `\r\n` not flagged; `record-shell` with `\r` flagged).
- [ ] **Step 2: Run** `cd victim && python -m unittest tests.test_manifest -v` → FAIL (no module `manifest`).
- [ ] **Step 3: Implement** `deploy/manifest.py` (hashlib, json, argparse; read files in binary).
- [ ] **Step 4: Run** the same command → PASS; full suite → OK.
- [ ] **Step 5: Model into git:** edit `.gitignore`, then `git add victim/model/operator.json`; verify `git ls-files victim/model` prints only `victim/model/operator.json` and `git check-ignore victim/model/sentinel_iforest.joblib` prints the path.
- [ ] **Step 6: Commit** `Block 1: manifest.py (sha256 manifest, compare, CRLF check); commit operator.json, keep joblib ignored`.

### Task 2: `deploy/deploy-victim.sh`

**Files:**
- Create: `deploy/deploy-victim.sh`
- Delete: `deploy/deploy.ps1`
- Modify: `victim/tests/test_record_shell.py:4` and `docs/project-guide.md:214,224` (replace `deploy/deploy.ps1` / `~/sentinel-scratch` with `bash deploy/deploy-victim.sh` / `~/sentinelai`)

**Interfaces:**
- Consumes: `manifest.py` CLI (Task 1).
- Produces: `bash deploy/deploy-victim.sh` (env `VICTIM`); on success the victim has `~/sentinelai/` = shipped files + `DEPLOYED.txt` with lines `commit=<40-hex>`, `dirty=yes|no`, `model_sha256=<hex>`, `files=<N>`, `deployed_at=<ISO-8601 UTC>`; exit 0. Any failure exits non-zero with `~/sentinelai` untouched.

The script, in order (`set -euo pipefail`, run from repo root via `cd "$(dirname "$0")/.."`, every ssh with `-o BatchMode=yes -o ConnectTimeout=5`):
1. File list = `git ls-files -- victim deploy requirements.txt` (requirements.txt may not exist yet; `git ls-files` just omits it). Print commit (`git rev-parse HEAD`) and dirty (`git status --porcelain` non-empty → `yes`).
2. `python deploy/manifest.py crlf .` on the list → abort on any hit.
3. `python deploy/manifest.py hash .` → local JSON (temp file).
4. `tar -cf - -T <list> | ssh $VICTIM 'rm -rf ~/sentinelai.new && mkdir ~/sentinelai.new && tar -xf - -C ~/sentinelai.new'`.
5. `ssh $VICTIM 'cd ~/sentinelai.new && python3 deploy/manifest.py hash .' < <list>` → remote JSON; `python deploy/manifest.py compare local remote` printed in full → abort if non-zero.
6. `ssh $VICTIM 'cd ~/sentinelai.new/victim && python3 -m unittest discover -s tests 2>&1 | tail -4; exit ${PIPESTATUS[0]}'` → on non-zero print `victim tests failed; ~/sentinelai unchanged` and exit 1.
7. On the victim: `bash ~/sentinelai.new/deploy/sentinelctl.sh stop` (pidfiles are in /tmp, so this stops a sentinel started from any copy); `rm -rf ~/sentinelai.old; [ -e ~/sentinelai ] && mv -T ~/sentinelai ~/sentinelai.old; mv -T ~/sentinelai.new ~/sentinelai; rm -rf ~/sentinelai.old ~/sentinel-scratch`.
8. If `cmp -s` shows `/usr/local/bin/skynet-record-shell` or `/etc/ssh/sshd_config.d/50-skynet.conf` differs from the deployed copies: `sudo -n bash ~/sentinelai/deploy/install-capture.sh install` (it runs `sshd -t` and rolls back on error). Print `capture wrapper reinstalled` or `capture wrapper unchanged`.
9. Write `DEPLOYED.txt` (fields above; `model_sha256` from the local manifest entry `victim/model/operator.json`) via `ssh $VICTIM 'cat > ~/sentinelai/DEPLOYED.txt'`. Print `deployed <commit> (dirty=<x>) to $VICTIM:~/sentinelai; restart: ssh $VICTIM bash sentinelai/deploy/sentinelctl.sh start`.

- [ ] **Step 1: Write the script and delete `deploy.ps1`; fix the three references.**
- [ ] **Step 2: Local checks:** `bash -n deploy/deploy-victim.sh` → no output; full desktop suite → OK.
- [ ] **Step 3: Negative check:** `VICTIM=kali@192.168.56.99 bash deploy/deploy-victim.sh` → non-zero exit at step 4 within ~10 s.
- [ ] **Step 4: Commit** `Block 1: deploy-victim.sh (tar over ssh to ~/sentinelai.new, sha256 compare, victim suite, swap, capture reinstall, DEPLOYED.txt); drop deploy.ps1`.

### Task 3: First live deploy (A2 evidence)

- [ ] **Step 1:** Start the old sentinel to exercise Review Focus 1: `ssh kali@192.168.56.10 'cd ~/sentinel-scratch && bash deploy/sentinelctl.sh start --no-llm'` → `sentinel started`.
- [ ] **Step 2:** `bash deploy/deploy-victim.sh` from a clean tree. Expected: every compare line `equal`, last line `N files: N equal, 0 changed, 0 missing, 0 extra`; victim suite `OK` (Python 3.14.4; the Linux-only tests run, not skipped); `sentinel stopped`; `DEPLOYED.txt` written.
- [ ] **Step 3:** Verify: `ssh kali@192.168.56.10 'cat ~/sentinelai/DEPLOYED.txt; ls -d ~/sentinel-scratch ~/sentinelai/.git 2>&1; ls ~/sentinelai/victim/model ~/sentinel.db'` → `commit=` equals `git rev-parse HEAD`, `dirty=no`; both `ls -d` say "No such file"; model dir lists `operator.json` only; `~/sentinel.db` still exists.
- [ ] **Step 4:** Start sentinel from the new path: `ssh kali@192.168.56.10 'bash ~/sentinelai/deploy/sentinelctl.sh start --no-llm && sleep 2 && bash ~/sentinelai/deploy/sentinelctl.sh status'` → `sentinel running`; then stop it.
- [ ] **Step 5:** Paste the compare summary line, test result line and `DEPLOYED.txt` into the notebook ("Block 1 result"). Commit `Block 1: first verified deploy to ~/sentinelai (notebook)`.

### Task 4: `script -f` (A3)

**Files:**
- Modify: `victim/session_capture/record-shell` (last `exec script ...` line: add `-f`)
- Test: `victim/tests/test_record_shell.py` (class `PtyModeTest`)

- [ ] **Step 1: Write the failing test** `test_typed_session_files_grow_before_exit` in `PtyModeTest`: same pty fork as `test_interactive_login_is_recorded_with_timing`; type `echo hi\r` one char per 0.05 s, drain 1.0 s, then — **before** sending `exit` — find the `*.meta.json`, and assert `os.path.getsize(base + ext) > 0` for `.in`, `.out`, `.tm`; then send `exit\r`, drain, `waitpid` (cleanup in `finally`).
- [ ] **Step 2: Prove it fails on the victim:** commit the test only, `bash deploy/deploy-victim.sh` → victim suite FAILS on `test_typed_session_files_grow_before_exit` (0-byte files), deploy aborts with `victim tests failed; ~/sentinelai unchanged`, and `DEPLOYED.txt` still shows the Task 3 commit (Review Focus 2).
- [ ] **Step 3: Fix:** `exec script -q -f --log-in ... -c "$LOGIN_SHELL -l"` in `record-shell`.
- [ ] **Step 4:** Commit, `bash deploy/deploy-victim.sh` → all equal, victim suite OK, output says `capture wrapper reinstalled`; `ssh kali@192.168.56.10 md5sum /usr/local/bin/skynet-record-shell` equals `md5sum victim/session_capture/record-shell` on the desktop.
- [ ] **Step 5: Live check through real sshd** (Git Bash on the desktop; the desktop key is in `deploy`'s authorized_keys):
  ```bash
  ( sleep 2; echo 'echo block1-flush-check'; sleep 8; echo exit ) | ssh -tt deploy@192.168.56.10 > /dev/null &
  sleep 6; ssh kali@192.168.56.10 'b=$(ls -t /var/log/skynet-sessions/*-deploy-*.meta.json | head -1); b=${b%.meta.json}; stat -c "%s %n" $b.in $b.out $b.tm'; wait
  ```
  Expected at second 6 (session still open): all three sizes > 0. Record the sizes and the session id in the notebook, marked **"connection test, drop when relabelling (Block 3, like H1)"**.
- [ ] **Step 6: Commit** `Block 1: record-shell uses script -f so typed sessions are visible while open (A3)`.

### Task 5: `requirements.txt` (I20)

**Files:**
- Create: `requirements.txt`
- Test: `victim/tests/test_requirements.py`

**Interfaces:**
- Produces: `requirements.txt` with exact `==` pins (desktop, measured 2026-12-02): `scikit-learn==1.9.1`, `numpy==2.5.2`, `scipy==1.18.1`, `joblib==1.6.0`, `threadpoolctl==3.7.0`, `narwhals==2.27.1`, `matplotlib==3.11.2`, `contourpy==1.4.0`, `cycler==0.12.1`, `fonttools==4.67.0`, `kiwisolver==1.5.1`, `packaging==26.3`, `pillow==12.3.0`, `pyparsing==3.3.3`, `python-dateutil==2.9.0.post0`, `six==1.17.0`, `pandas==3.1.0`, `tzdata==2026.3`. Header comment: desktop Python 3.12.9 trains and evaluates; the victim needs only the Python 3.14 standard library (no install); `pip install -r requirements.txt`.

- [ ] **Step 1: Write failing tests:** `test_file_exists_and_every_line_is_pinned` (each non-comment, non-blank line matches `^[A-Za-z0-9_.-]+==\S+$`); `test_every_third_party_import_is_pinned` (scan `*.py` under `victim/`, `deploy/`, `attacker/`, `ml_study/` where they exist; top-level module of each `import x` / `from x import` via `ast`; drop `sys.stdlib_module_names`, `__future__`, and names that are local modules (a `<name>.py` or package dir anywhere in the repo); map `sklearn→scikit-learn`, `dotenv→python-dotenv`, `PIL→pillow`, `dateutil→python-dateutil`; each remaining name must be a pinned dist); `test_installed_versions_match_pins` (for each pin, `importlib.metadata.version(dist)` equals the pin; `skipTest` when the dist is not installed, so the victim skips it).
- [ ] **Step 2: Run** `python -m unittest tests.test_requirements -v` → FAIL (file missing).
- [ ] **Step 3: Write `requirements.txt`.** If the import scan names a package not listed above, pin it at its installed version (do not weaken the test).
- [ ] **Step 4: Run** → PASS on the desktop; full suite OK.
- [ ] **Step 5: Commit** `Block 1: pinned requirements.txt for the desktop + test that every third-party import is pinned (I20)`; then `bash deploy/deploy-victim.sh` → victim suite OK with `test_installed_versions_match_pins` skipped.

### Task 6: Lab check (I21)

**Files:**
- Create: `deploy/lab_check.py`, `deploy/lab-check.sh` (`cd` to repo root; `exec python deploy/lab_check.py "$@"`)
- Test: `victim/tests/test_lab_check.py`

**Interfaces:**
- Consumes: `DEPLOYED.txt` format (Task 2); `VICTIM`, `KALI`, `VBOXMANAGE` env defaults.
- Produces:
  - `Check = namedtuple("Check", "name ok detail")`; `ok` is `True`, `False`, or `None` (INFO, never fails).
  - `vms_check(runningvms_output: str, names=("Rostelserver", "kali-linux-2026.2-virtualbox-amd64")) -> Check`
  - `skew_check(name: str, t_before: float, t_remote: float, t_after: float, limit: float = 1.0, fix: str = "") -> Check` — skew = `t_remote - (t_before + t_after) / 2`; FAIL if `abs(skew) > limit`; detail `"skew +0.50 s"` plus `"; fix: <fix>"` on FAIL.
  - `nft_check(sentinel_running: bool, tables_output: str) -> Check` — OK if `table inet sentinel` in output; else OK with detail `"absent (created when sentinel starts)"` if not running; else FAIL.
  - `md5_check(name: str, local_md5: str, remote_md5: str) -> Check`
  - `deployed_check(deployed_text: str, head: str) -> Check` — FAIL if text empty, `commit` ≠ head (detail `"victim at <7>, desktop at <7>: run bash deploy/deploy-victim.sh"`), or `dirty=yes`.
  - `disk_check(free_bytes: int, min_bytes: int = 1_000_000_000) -> Check`
  - `format_line(c: Check) -> str` → `"OK   name  detail"`, `"FAIL name  detail"`, `"INFO name  detail"`.
  - `main(argv=None, run=subprocess.run) -> int` — runs the checks below in order, prints one line each, returns 1 if any `ok is False`, else 0. A failing ssh makes only the checks that need that host FAIL (detail `"ssh failed: <stderr first line>"`); the rest still run.

Checks in `main` (every ssh: `-o BatchMode=yes -o ConnectTimeout=5`, subprocess `timeout=15`):
1. `vms` — `VBoxManage list runningvms`.
2. `ssh_victim`, `ssh_kali` — `ssh <host> true`.
3. `clock_victim` — desktop `time.time()` before/after `ssh $VICTIM date +%s.%N`; fix `ssh $VICTIM sudo chronyc makestep`.
4. `clock_kali` — same against Kali; the check compares Kali to the victim (difference of the two skews vs the desktop); fix `ssh $KALI sudo systemctl restart systemd-timesyncd`.
5. `nft_helper` — `ssh $VICTIM sudo -n /usr/local/sbin/sentinel-nft list` exit 0.
6. `nft_table` — `nft_check(<"sentinel running" in sentinelctl status>, ssh $VICTIM sudo -n nft list tables)`.
7. `capture` — `md5_check` of `victim/session_capture/record-shell` (desktop `hashlib.md5`) vs `md5sum /usr/local/bin/skynet-record-shell`; `capture_conf` — same for `victim/session_capture/sshd-skynet.conf` vs `/etc/ssh/sshd_config.d/50-skynet.conf`.
8. `deployed` — `deployed_check(cat ~/sentinelai/DEPLOYED.txt, git rev-parse HEAD)`.
9. `sentinel` — INFO with `bash ~/sentinelai/deploy/sentinelctl.sh status` output.
10. `disk_victim` — `df -B1 --output=avail /` on the victim.

- [ ] **Step 1: Write failing tests** (pure functions, no network): `test_vms_check_both_running`, `test_vms_check_missing_kali_fails`; `test_skew_check_ok_under_limit` (before 100.0, remote 100.6, after 100.2 → ok, detail contains `+0.50`); `test_skew_check_fails_over_limit` (remote 102.0 → FAIL, detail contains the fix string); `test_nft_check_present_ok`, `test_nft_check_absent_while_stopped_ok`, `test_nft_check_absent_while_running_fails`; `test_md5_check_mismatch_fails`; `test_deployed_check_ok`, `test_deployed_check_old_commit_fails`, `test_deployed_check_dirty_fails`, `test_deployed_check_missing_file_fails`; `test_disk_check_low_fails` (500 MB); `test_format_line_prefixes`; `test_main_reports_every_check_when_ssh_fails` (fake `run` returning returncode 255 for every `ssh` call and a runningvms output with both VMs: `main` returns 1, prints a line for each of the 12 check names `vms ssh_victim ssh_kali clock_victim clock_kali nft_helper nft_table capture capture_conf deployed sentinel disk_victim`, and the `capture` line says `ssh failed`).
- [ ] **Step 2: Run** `python -m unittest tests.test_lab_check -v` → FAIL (no module).
- [ ] **Step 3: Implement** `deploy/lab_check.py` and `deploy/lab-check.sh`.
- [ ] **Step 4: Run** → PASS; full suite OK.
- [ ] **Step 5: Live:** commit, deploy, then `bash deploy/lab-check.sh` with both VMs up → all OK/INFO, exit 0. Then power Kali off (`ssh kali@192.168.56.20 sudo systemctl poweroff`) → `vms`, `ssh_kali`, `clock_kali` FAIL, all other lines still printed, exit 1. Start Kali again (`"$VBOXMANAGE" startvm kali-linux-2026.2-virtualbox-amd64 --type headless`).
- [ ] **Step 6: Commit** `Block 1: lab-check (VMs, ssh, clocks, nft, capture md5, deployed commit, sentinel, disk) (I21)` (if Step 5 needed no code change, this is the Step 5 commit) and deploy so the victim copy matches HEAD.

### Task 7: Snapshots and cold start

- [ ] **Step 1:** With lab-check all OK, power both VMs off from inside (`ssh <host> sudo systemctl poweroff`), wait until `"$VBOXMANAGE" list runningvms` is empty.
- [ ] **Step 2:** `"$VBOXMANAGE" snapshot Rostelserver take block1-known-good-2026-12-03 --description "Block 1: ~/sentinelai at <commit>, capture with script -f, lab-check OK"`; same for `kali-linux-2026.2-virtualbox-amd64`. Verify `snapshot <vm> list` shows it on both.
- [ ] **Step 3: Cold start:** `"$VBOXMANAGE" snapshot <vm> restore block1-known-good-2026-12-03` for both, then `startvm <vm> --type headless`; wait ~60 s; `bash deploy/lab-check.sh`. Expected exit 0. If a `clock_*` line FAILs, run the printed fix, rerun, and record both outputs (the I21 behaviour being proven); if anything else FAILs, fix it in this block before closing.
- [ ] **Step 4:** Notebook: snapshot names, date, commit, and the cold-start lab-check output.

### Task 8: Close the block (protocol step 7)

- [ ] **Step 1:** Full desktop suite OK; last deploy all `equal` + victim suite OK; `bash deploy/lab-check.sh` exit 0.
- [ ] **Step 2:** `docs/dev/self-review-2026-12-02.md`: mark A2, A3, I20, I21 `FIXED <commit>`.
- [ ] **Step 3:** Master plan status table: Block 1 ☑ with a link to this plan; notebook "Block 1 result (date)" with the deploy summary, the live `-f` sizes, cold-start lab-check output, snapshot names, and the connection-test session id for Block 3.
- [ ] **Step 4:** Commit `Block 1 closed: deploy, script -f, lab-check, requirements, snapshots`.

## Done when (Block 1 brief)

- [ ] lab-check passes from a cold start (Task 7 Step 3)
- [ ] deploy reports all checksums equal and the victim suite green (Tasks 3, 4, 5)
- [ ] a typed session's `.in/.out/.tm` grow mid-session on the victim (Task 4 Step 5)
- [ ] snapshots exist (Task 7 Step 2)

## Out of scope

- Any model or policy change: Blocks 5 and 6. Classes/accounts and dropping the Task 4 connection-test session: Block 3.
- Making the nft table survive reboot (not needed, see Decisions). Guest Additions time sync (NTP covers it; lab-check measures it).
- `docs/project-guide.md` beyond the two stale lines: Block 10.

## Anti-shortcut self-review

- Every finding ID (A2, A3, I20, I21) has a task and a check that fails without the fix: see Finding coverage.
- Nothing is fixed only by documenting.
- No step says "update/improve/handle" without the exact change: the deploy steps, check names, thresholds (1.0 s skew, 1 GB disk), pins and test names are fixed above.
- Live evidence: Task 3 (deploy output), Task 4 Step 5 (mid-session sizes through real sshd), Task 6 Step 5 and Task 7 Step 3 (lab-check outputs), all copied into the notebook.
