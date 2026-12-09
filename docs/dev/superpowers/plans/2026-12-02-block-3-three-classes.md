# Block 3 — Three classes, labels by account: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** classes become `human`, `script`, `ai_agent`; a new session's label comes from its login account; the 129
existing labels move over without loss (except the decided exclusions); no code path treats a class as "not modelled".

**Architecture:** historical rows of `labels.csv` are migrated once and then frozen (their ledger labels are kept; time
matching is never rerun for labels). Sessions that start on or after a fixed cut-over time get their label from the
account table. The model file gets format version 2 (3 classes); version 1 is refused. A class with no training data
can never be ruled out of the prediction set, so until typed human data exists the model alone never blocks anyone
(only bait does).

**Tech Stack:** Python 3.14 stdlib on the victim, Python 3.12 + scikit-learn 1.9.1 on the desktop, `unittest`, bash,
OpenSSH `Match User`.

**Spec:** `docs/dev/superpowers/plans/2026-12-02-remake-master-plan.md` (Block 3 brief) + `docs/dev/self-review-2026-12-02.md`
+ `docs/story.md` ("Response policy"). Research: `docs/lab-notebook.md`, "Block 3 research (2026-12-02)".

## Decisions (settled with the student, 2026-12-02)

| Decision | Choice | Why |
|---|---|---|
| Classes | `CLASSES = ("script", "human", "ai_agent")` | Block 2; old order minus `owner` |
| Accounts | `intruder` → human (new; typed intruder sessions from any IP); `deploy` → human (owner, typed); `testuser` → script (bots); `agentlab` → ai_agent; `backup-svc` = honey account, no label | brief; `testuser`/`agentlab` keep their names so no generator changes |
| `owner_jobs` sessions (38) | `script`, `label_source = ledger:owner_jobs`; `attacker/scenarios/owner_jobs.py` deleted | automation is automation whoever owns it; the flag lets Block 5 hold them out. The script must go: under the account rule its `deploy` runs would be labelled `human` |
| Ledger-less `uname -sr` owner session (`exec-deploy-192.168.56.1-55527-4421`, 2026-11-26) | excluded (connection test, like H1) | one exec command with no ledger row; nothing says a person typed it |
| H1 + Block 1 flush check (`1796165264-deploy-6014`) | excluded by id in `victim/logs/sessions/excluded.csv` | connection tests, not data |
| Historical vs new | sessions with `started_epoch < ACCOUNT_LABELS_FROM = 1796169600.0` (2026-12-02 03:00 UTC+3; moved from 12-03 00:00 after the final review so the live check can run on 12-02) keep their migrated ledger labels and are never relabelled; later sessions are labelled by account only | old `testuser` recordings may hold unmatched tests, so the account rule is not applied backwards |
| "Not modelled" (I25) | one generic rule in `OperatorModel.conformal_set`: a class absent from the model's `labels` is always in the set | replaces the special cases; makes the A1 failure impossible while `human` has no data |
| Model file | `operator.json` version 2 (3 classes); `OperatorModel` refuses `version != 2` or any label outside `CLASSES` with a `ValueError` that names `operator_train.py`. Task 2 reruns `operator_train.py` once to write a v2 model + test fixture | the live path and the parity test need a v2 file; this run is a format migration, not a result (Block 5 owns results) |
| Policy rule 2 | "`human` in the set and no bait hit → at most review"; a bait hit lifts rule 2 (story: bait blocks anyone); rule 1 (whitelist) still caps everything | `docs/story.md` response policy; Block 6 owns the rest of the policy |
| `[operator.cost]` | `owner` row removed; `human = { allow = 5, watch = 3, review = 2, block = 100 }` (human now includes the owner) | checks in Task 3 |
| `labels.csv` columns | `session_id,label,label_source,source,run_id,user,src_ip,started_epoch,mode,n_commands,fixture`; `label_source` ∈ {`ledger`, `ledger:owner_jobs`, `account`}; `source` = `lab` (Block 4 adds `external`) | research: Cowrie sessions map onto our exec format, so Block 4 only adds rows |
| `intruder` password | from env `SKYNET_INTRUDER_PW` when `install-capture.sh` creates the user; never committed | no secrets in git |
| `attacker/collect.sh` | deleted; collecting is just `ssh intruder@192.168.56.10` | no ledger needed any more |
| Class targets (I7) | script 40+, human 20+ typed sessions on ≥ 3 days (≥ 5 of them `deploy`), ai_agent 30+ | owner class folded into human |

## Global Constraints

- Victim code is stdlib-only; victim runs Python 3.14, the desktop trains.
- Tests are `unittest`: `python -m unittest discover -s tests` from `victim/`; the full suite stays green at every commit.
- Never commit secrets (`.env`, keys, `agentlab.pw`, the intruder password).
- Lab VMs and lab accounts are disposable decoys: no hardening for their sake. Keep the desktop firewall scope and the agent target lock.
- The student writes all report prose; Claude writes code, data, tables.
- Proportion rule (I19): no extra rigor beyond what each check below needs.

## Review Focus

1. A real typed session from a non-whitelisted IP must never be blocked without a bait hit (A1) → Task 3, `test_typed_session_from_foreign_ip_not_blocked`.
2. The class change breaks an old file silently (labels.csv, fixtures, model JSON, a `sentinel.db` with an `owner` column) → Tasks 1, 2: migration test, v1 model refused, DB migration test.
3. A connection test made with a lab account after the cut-over gets labelled as data → `excluded.csv` (Task 1); rule "connection tests use `kali`" written in the notebook (Task 7).
4. A feature recovers the account (label leak) → Task 4.
5. The victim runs different code or model than tested (A2) → Task 7 deploy checksum + victim suite.

## Finding coverage

| Finding | Task | Check that fails without the fix |
|---|---|---|
| D1 time-matched labels | 1, 5, 7 | `test_account_label_without_ledger`; live: plain `ssh intruder@victim` → `human`, `label_source=account`, empty `run_id` |
| D2 owner vs human role-play | 1, 2 | `test_deploy_is_human`; `test_classes_are_three` |
| I24 scripted owner data | 1, 5 | `test_migration_keeps_every_v1_session` (38 rows `script` / `ledger:owner_jobs`); `test_no_owner_left` (file gone) |
| I25 "not modelled" cases | 2 | `test_unmodelled_class_always_in_set`; `test_no_owner_left` greps for `not modelled` / `not_modelled` |
| H1 test session | 1 | `test_excluded_never_written`; H1's id in `excluded.csv`, not in `labels.csv` |
| I7 targets restated | 6 | `test_targets_three_classes`; regenerated `docs/dataset.md` |
| Label-leak check (brief) | 4 | `test_features_ignore_account`, `test_feature_code_reads_no_identity` (each shown to fail on a planted leak) |
| A1 (model side; the class switch touches it) | 2, 3 | `test_typed_session_from_foreign_ip_not_blocked` (fails on 135a2f6) |

None of these is fixed by documentation alone.

## Out of scope

Retraining for results, uncertainty method, bait-weight analysis (Block 5); per-IP evidence, auth.log check, `exit`
filtering, the pty stopgap rule (Block 6); collecting typed sessions, the student collection guide, external data,
`framework` column (Block 4); dashboard (Block 7); renames to Skynet (Blocks 7, 10).

---

### Task 1: Labels by account, migration of the 129 labels

**Files:**
- Modify: `victim/label_sessions.py`, `victim/tests/test_label_sessions.py`
- Create: `victim/logs/sessions/excluded.csv` (`session_id,reason`), `victim/tests/data/labels_v1.csv` (byte copy of today's `labels.csv`, the frozen "before")
- Changed by the migration run: `victim/logs/sessions/labels.csv`, the 38 `owner_jobs` fixture JSONs (label field); the fixture of `exec-deploy-192.168.56.1-55527-4421` deleted

**Interfaces:**
- Produces (in `label_sessions.py`):
  - `ACCOUNT_LABELS = {"intruder": "human", "deploy": "human", "testuser": "script", "agentlab": "ai_agent"}`
  - `ACCOUNT_LABELS_FROM = 1796169600.0`
  - `CSV_FIELDS = ("session_id", "label", "label_source", "source", "run_id", "user", "src_ip", "started_epoch", "mode", "n_commands", "fixture")`
  - `EXCLUDED_NAME = "excluded.csv"`; `read_excluded(sessions_dir) -> dict[str, str]` (id → reason; missing file → `{}`)
  - `account_label(session) -> tuple[str | None, str]` → `(label, "account")` or `(None, "")`
  - `migrate_v1(sessions_dir, ledger_paths) -> dict[str, int]` (label → count after migration); no-op returning current counts when the header already has `label_source`; raises `ValueError` naming the session for an `owner` row that is not excluded and whose run's tool does not start with `owner_jobs`
  - `write_labelled(rows, out_dir) -> str` takes dict rows (every `CSV_FIELDS` key except `fixture`, plus `"session"`: the `Session`), writes fixtures + csv, returns the csv path
- Removed: `match()`, `OWNER_IP`, `OWNER_USER`, `--owner-ip`. Kept, for `run_id` only: `run_of`, `align_ledger`, `estimate_offset`, `shift_ledger`, `--ledger`, `--clock-skew`. `_valid_runs` maps a legacy ledger label `owner` to `script` when the row's `tool` starts with `owner_jobs`, else drops the row (ledger files are not rewritten).

- [ ] **Step 1: Write the failing tests** in `test_label_sessions.py`. Delete the `match`/owner-IP tests (`test_ledger_window_labels`, `test_owner_by_host_ip`, `test_ledger_beats_owner_rule`, the two overlap tests, `test_bad_ledger_rows_ignored`); keep the `run_of` / align / offset tests.

```python
NEW = ACCOUNT_LABELS_FROM + 60
def test_account_label_without_ledger(self):
    self.assertEqual(account_label(sess("a", user="intruder", ip="10.1.2.3", start=NEW)), ("human", "account"))
    self.assertEqual(account_label(sess("b", user="testuser", start=NEW)), ("script", "account"))
    self.assertEqual(account_label(sess("c", user="agentlab", start=NEW)), ("ai_agent", "account"))
def test_deploy_is_human(self):
    self.assertEqual(account_label(sess("d", user="deploy", ip="192.168.56.1", start=NEW))[0], "human")
def test_no_label_before_cutover_or_unknown_account(self):
    self.assertEqual(account_label(sess("e", user="intruder", start=ACCOUNT_LABELS_FROM - 1)), (None, ""))
    for u in ("backup-svc", "kali", "root"):
        self.assertEqual(account_label(sess("f", user=u, start=NEW)), (None, ""))
def test_excluded_never_written(self):
    # main() on a temp dir holding a v2 labels.csv (header only), an excluded.csv listing "x", and fixtures
    # "x" and "y" (intruder, start NEW) -> labels.csv has "y" only; no x fixture written in --out
def test_main_keeps_frozen_rows(self):
    # existing v2 row (label_source=ledger, script) survives main() byte-identical with no --ledger;
    # a new intruder recording is added as human / account / lab with run_id ""
def test_main_refuses_v1_csv(self):
    # v1 header in --out -> SystemExit whose message contains "--migrate-v1"
def test_migrate_v1_maps_owner_jobs(self):
    # temp dir: v1 csv with owner row (its run's tool "owner_jobs:health"), a script row, an owner row listed in
    # excluded.csv -> rows: (script, ledger:owner_jobs), (script, ledger); excluded row and its fixture gone;
    # owner fixture JSON now has "label": "script"; a second migrate_v1 call changes nothing
def test_migrate_v1_refuses_unknown_owner(self):
    # owner row whose run tool is "playbook" -> ValueError containing that session id
def test_migration_keeps_every_v1_session(self):   # real data
    v1, v2 = rows(V1_CSV), rows(LABELS_CSV); ex = read_excluded(SESSIONS)
    old = [r for r in v2 if float(r["started_epoch"]) < ACCOUNT_LABELS_FROM]
    self.assertEqual({r["session_id"] for r in v1} - set(ex), {r["session_id"] for r in old})
    by = {r["session_id"]: r for r in v2}
    for r in v1:
        if r["session_id"] in ex:
            continue
        want = ("script", "ledger:owner_jobs") if r["label"] == "owner" else (r["label"], "ledger")
        got = by[r["session_id"]]
        self.assertEqual((got["label"], got["label_source"], got["source"]), (*want, "lab"))
        self.assertEqual(load_fixture(os.path.join(SESSIONS, got["fixture"])).label, want[0])
    self.assertEqual(Counter(r["label"] for r in old), {"script": 81, "ai_agent": 47})
```

- [ ] **Step 2: Run** `python -m unittest tests.test_label_sessions -v` (from `victim/`). Expected: FAIL, `ImportError` on `account_label`.
- [ ] **Step 3: Implement** the interfaces in `label_sessions.py`; rewrite the module docstring (labels by account; historical rows frozen; ledger only for `run_id`). `main`: v1 header in `--out` → exit "run --migrate-v1 first"; read frozen rows; load recordings + fixtures; add account-labelled sessions not already in the csv and not excluded; print counts per class and per `label_source`, the unlabelled sessions (id, user, ip, start) and the excluded ones (id, reason). `--migrate-v1` runs `migrate_v1(--out, --ledger or attacker/ledger*.jsonl)`, prints the counts and exits.
- [ ] **Step 4: Fill `excluded.csv`:** `exec-deploy-192.168.56.1-55527-4421,connection test: uname -sr with no ledger row (2026-11-26)`; `1796165264-deploy-6014,Block 1 flush check (2026-12-02)`; H1: `ssh kali@192.168.56.10 "grep -l ok-deploy /var/log/skynet-sessions/*"` (lab up first: `bash deploy/lab-check.sh`) gives its file; add `<session_id from its .meta.json>,H1 connection test: echo ok-deploy; uptime (2026-12-02)`. If grep finds nothing, H1 was never recorded: add no row, write that in the notebook (Task 7).
- [ ] **Step 5: Migrate:** copy `victim/logs/sessions/labels.csv` to `victim/tests/data/labels_v1.csv`, then `python victim/label_sessions.py --out victim/logs/sessions --migrate-v1`. Expected: `script=81 human=0 ai_agent=47`, 1 v1 row excluded.
- [ ] **Step 6: Run** the full suite from `victim/`. Expected: OK (`CLASSES` still has `owner`; nothing else read the removed names — if `operator_train`/`dataset_stats` tests fail on the new csv columns, fix them in this task).
- [ ] **Step 7: Commit** `Block 3: labels by account, labels.csv v2 with label_source/source, owner_jobs -> script (D1, D2, I24, H1)`.

### Task 2: Three classes everywhere, model format v2, an unseen class is never ruled out

**Files:**
- Modify: `victim/sessions.py` (`CLASSES`, `Session.label` comment), `attacker/ledger.py` (`CLASSES`), `victim/operator_model.py`, `victim/operator_train.py`, `victim/db.py`, `victim/config.toml` (`[operator]` comment, `[operator.cost]`, `[operator.bait_lr]`), `victim/response_policy.py` (rule 2 class name only), `victim/dataset_stats.py` (`COLORS`, `TARGETS` keys; numbers in Task 6)
- Regenerate (by running `operator_train.py`): `victim/model/operator.json`, `victim/tests/data/operator_model_fixture.json`, `docs/operator-results.md`, `docs/operator-results.json`, `docs/figures/` operator figures
- Test: create `victim/tests/test_classes.py`; update `test_sessions.py`, `test_operator_model.py`, `test_operator_train.py`, `test_db.py`, `test_response_policy.py`, `test_dataset_stats.py`, `test_operator_features.py`, `test_ledger.py`, `test_session_follower.py`

**Interfaces:**
- Produces: `CLASSES = ("script", "human", "ai_agent")`; `MODEL_VERSION = 2` in `operator_model.py`; `OperatorModel(doc)` raises `ValueError` (message names `operator_train.py` and the bad value) when `doc.get("version") != 2` or a model label is not in `CLASSES`; `conformal_set(probs)` = today's set over the modelled classes **plus every class not in `self.modelled`** (never empty). `operator_train.run` writes `"version": 2`; `res["deployed"]["never_ruled_out"]` replaces `"not_modelled"` (rendered as "no training data, always kept in the set: …"); `owner_pty` and its warning removed; the `SHAPE_FEATURES` comment no longer mentions owner.
- DB: `beliefs` columns `script REAL, human REAL, ai_agent REAL`; `db._migrate` drops and recreates `beliefs` when it has an `owner` column (beliefs are recomputed by the follower) and runs `UPDATE sessions SET label = NULL WHERE label = 'owner'`.

- [ ] **Step 1: Write the failing tests**

```python
# test_classes.py
def test_classes_are_three(self):
    self.assertEqual(CLASSES, ("script", "human", "ai_agent"))
    self.assertEqual(ledger.CLASSES, CLASSES)
def test_no_owner_left(self):
    for path in ("sessions.py", "operator_model.py", "operator_train.py", "response_policy.py", "db.py",
                 "dataset_stats.py", "label_sessions.py", "config.toml", "../attacker/ledger.py"):
        text = open(os.path.join(HERE, path), encoding="utf-8").read()
        self.assertNotRegex(text, r"[\"']owner[\"']|^\s*owner\s*=|\bowner\s*=\s*[0-9{]|not[ _]modelled", path)
# test_operator_model.py
def test_v1_model_refused(self):
    with self.assertRaisesRegex(ValueError, "operator_train"):
        OperatorModel({**self.m.doc, "version": 1})
def test_old_label_refused(self):
    doc = json.loads(json.dumps(self.m.doc)); doc["model"]["labels"][0] = "owner"
    with self.assertRaisesRegex(ValueError, "owner"):
        OperatorModel(doc)
def test_unmodelled_class_always_in_set(self):          # replaces test_not_modelled_never_in_set
    unseen = set(CLASSES) - self.m.modelled
    self.assertEqual(unseen, {"human"})                   # fixture trained before typed human data exists
    self.assertTrue(unseen <= self.m.conformal_set({"script": 0.0, "human": 0.0, "ai_agent": 1.0}))
# test_db.py
def test_old_beliefs_table_migrated(self):
    # file DB created with the old beliefs DDL (owner column) and a sessions row with label 'owner'
    # -> after db.connect(path): beliefs columns == {"session_id","idx","script","human","ai_agent","cset"},
    #    that sessions.label is NULL, and store_session(...) with a 3-class belief succeeds
```

Update existing tests that name `owner`: `test_conformal_set_nonempty` (3-class dict), `test_fixture_round_trip` (label `"human"`), `test_follower_owner_fixture_never_blocks` → `test_follower_owner_session_never_blocks` (same deploy exec fixture, same two IPs), `test_dataset_stats`, `test_operator_train`, `test_ledger`, the `owner` comment in `test_operator_features.py` (→ "a person").
- [ ] **Step 2: Run** the full suite. Expected: the new tests FAIL (`owner` still in `CLASSES`, v1 accepted).
- [ ] **Step 3: Implement.** `config.toml`: delete the `owner` cost row and every `owner = …` entry in `[operator.bait_lr]`; set `human = { allow = 5, watch = 3, review = 2, block = 100 }`; rewrite the cost comment's checks as "a human at 0.9 → review; an AI agent at 0.97 → block; human 0.3 / AI 0.7 → review"; the `[operator]` comment says `(script / human / ai_agent)`. `response_policy.py`: rule 2 tests `"human" in cset` (bait exception comes in Task 3).
- [ ] **Step 4: Regenerate the model** on the desktop: `python victim/operator_train.py`. Expected: prints `… deployed <kind> …`; `victim/model/operator.json` has `"version": 2`, `"classes": ["script", "human", "ai_agent"]`, model labels `["ai_agent", "script"]`.
- [ ] **Step 5: Run** the full suite. Expected: OK.
- [ ] **Step 6: Commit** `Block 3: three classes, model format v2, a class without data is never ruled out (D2, I25)`.

### Task 3: Rule 2 follows the story; A1 regression

**Files:** Modify `victim/response_policy.py` (rule 2 + docstring); Test `victim/tests/test_response_policy.py`, `victim/tests/test_session_follower.py`

**Interfaces:** `decide(belief, cset, hits, src_ip, n_commands, whitelist, cfg)` keeps its signature. Rule 2: `"human" in cset and not hits` → cap at review, reason `rule 2: human is in the set {…} and no bait hit, never blocked on the model alone`. With a hit, rule 2 does not cap and adds the reason `rule 2: human is in the set but bait was hit (bait blocks anyone)`. Rule 1 (whitelist) still caps first.

- [ ] **Step 1: Write the failing tests**

```python
AI = {"script": 0.0, "human": 0.05, "ai_agent": 0.95}
def test_human_in_set_never_blocked_without_bait(self):     # renamed from test_owner_in_set_never_blocked
    self.assertEqual(decide(AI, frozenset({"human", "ai_agent"}), [], "10.0.0.9", 8, [], CFG).action, "review")
def test_bait_hit_blocks_with_human_in_set(self):
    d = decide(AI, frozenset({"human", "ai_agent"}), [OBEY], "10.0.0.9", 8, [], CFG)
    self.assertEqual((d.action, d.ttl), ("block", 120))
def test_whitelist_caps_bait_block(self):
    d = decide(AI, frozenset({"ai_agent"}), [OBEY], "192.168.56.1", 8, ["192.168.56.1"], CFG)
    self.assertEqual(d.action, "review")
def test_cost_checks_from_config(self):     # the three checks in config.toml, through expected_costs only
    pick = lambda b: min(ACTIONS, key=lambda a: (expected_costs(b, CFG["cost"])[a], RANK[a]))
    self.assertEqual(pick({"script": 0, "human": 0.9, "ai_agent": 0.1}), "review")
    self.assertEqual(pick({"script": 0, "human": 0.03, "ai_agent": 0.97}), "block")
    self.assertEqual(pick({"script": 0, "human": 0.3, "ai_agent": 0.7}), "review")
# test_session_follower.py
def test_typed_session_from_foreign_ip_not_blocked(self):
    # A1 reproduction: tests/data/rec/typed-4cmds written as a pty recording, user intruder, src 192.168.56.30,
    # real fixture model, now = start + 60 -> no "block" among the actions and self.run.blocked == {}
```

- [ ] **Step 2: Run** `python -m unittest tests.test_response_policy tests.test_session_follower -v`. Expected: `test_bait_hit_blocks_with_human_in_set` FAILS (Task 2's plain rename caps it). Prove the A1 test bites: `git worktree add <scratch>/old 135a2f6`, copy the new test method into `<scratch>/old/victim/tests/test_session_follower.py` (with user `testuser`), run it there. Expected: FAIL with a block of 120 s, as in the audit. Remove the worktree.
- [ ] **Step 3: Implement** rule 2 as specified; update the docstring's rules list (rule 2 text; rule 3: "a block needs human out of the set or a bait hit").
- [ ] **Step 4: Run** the full suite. Expected: OK (the AI fixture still blocks: it has an `obey` hit).
- [ ] **Step 5: Commit** `Block 3: rule 2 = human in set -> review unless bait was hit; typed-4cmds regression (A1)`.

### Task 4: Label-leak check

**Files:** Create `victim/tests/test_label_leak.py`

**Interfaces:** consumes `operator_features.session_features`, `FEATURE_NAMES`, `sessions.load_fixture`, `label_sessions.CSV_NAME`.

- [ ] **Step 1: Write the tests**

```python
ACCOUNTS = ("deploy", "testuser", "agentlab", "intruder", "backup-svc")
def neutral(s):          # the same session with the account erased everywhere it could appear
    swap = lambda t: functools.reduce(lambda a, u: a.replace(u, "zz"), ACCOUNTS, t)
    cmds = tuple(dataclasses.replace(c, text=swap(c.text)) for c in s.commands)
    return dataclasses.replace(s, user="zz", src_ip="10.9.9.9", src_port=1, session_id="zz", commands=cmds)
def test_features_ignore_account(self):
    for s in labelled_fixtures():                     # every row of logs/sessions/labels.csv
        self.assertEqual(session_features(s, []), session_features(neutral(s), []), s.session_id)
def test_feature_code_reads_no_identity(self):
    src = inspect.getsource(operator_features)
    for token in (".user", ".src_ip", ".src_port", ".session_id", "/home/"):
        self.assertNotIn(token, src)
@unittest.skipUnless(HAVE_SKLEARN, "desktop only")
def test_training_rows_carry_no_bait(self):           # bait homes differ by account (deploy has none)
    rows = operator_train.load_dataset(SESSIONS, LEDGERS, load_catalog())
    for name in ("bait_read", "bait_obey", "honeytoken_use", "honey_login"):
        self.assertTrue(all(r["x"][FEATURE_NAMES.index(name)] == 0.0 for r in rows), name)
```

- [ ] **Step 2: Run** `python -m unittest tests.test_label_leak -v`. Expected: PASS (no leak today). Then prove the check bites: add `"n_commands": n + (s.user == "agentlab")` temporarily in `session_features`, rerun, expect `test_features_ignore_account` and `test_feature_code_reads_no_identity` to FAIL; revert; rerun → PASS. Both outcomes go into the notebook (Task 7).
- [ ] **Step 3: Commit** `Block 3: label-leak check, no feature can see the account`.

### Task 5: Victim accounts and capture

**Files:** Modify `deploy/install-capture.sh`, `victim/session_capture/sshd-skynet.conf`, `deploy/bait/catalog.json` (`lab_users` and `bait_homes` gain `intruder`), `victim/tests/test_classes.py`; Delete `attacker/collect.sh`, `attacker/scenarios/owner_jobs.py`

**Interfaces:** `sshd-skynet.conf`: `Match User deploy,intruder,testuser,agentlab,backup-svc` and the account comment rewritten (`intruder` = typed human intruder, `deploy` = owner, both labelled human). `install-capture.sh install`: if `intruder` is missing, `useradd -m -s /bin/bash intruder` and `chpasswd` from `SKYNET_INTRUDER_PW` (exit 1 with "set SKYNET_INTRUDER_PW" when it is unset); header comment lists the account map. Bait for `/home/intruder` comes from the existing `deploy/install-bait.sh` once the catalog lists it.

- [ ] **Step 1: Write the failing tests** in `test_classes.py`: `test_capture_conf_matches_lab_accounts` — the `Match User` list equals `set(ACCOUNT_LABELS) | {"backup-svc"}`; `test_catalog_has_intruder` — `"intruder"` in `lab_users` and in `bait_homes`; `test_retired_scripts_gone` — `attacker/collect.sh` and `attacker/scenarios/owner_jobs.py` do not exist.
- [ ] **Step 2: Run** them. Expected: FAIL.
- [ ] **Step 3: Implement.** `grep -rn "collect.sh\|owner_jobs.py" deploy victim attacker docs/lab` and replace each live reference with `ssh intruder@192.168.56.10` (one line each; dated notebook entries stay as written).
- [ ] **Step 4: Run** the full suite. Expected: OK.
- [ ] **Step 5: Commit** `Block 3: intruder account, capture + bait for it, collect.sh and owner_jobs.py retired (D1, I24)`.

### Task 6: Dataset stats on three classes

**Files:** Modify `victim/dataset_stats.py`, `victim/tests/test_dataset_stats.py`; Regenerate `docs/dataset.md`, `docs/figures/dataset_gaps.png`

**Interfaces:** `TARGETS = {"script": (40, None), "human": (20, None), "ai_agent": (30, None)}`, `MIN_HUMAN_DAYS = 3`, `MIN_OWNER_HUMAN = 5`. `compute()` gains `"by_user": {user: {class: n}}` and `"label_sources": {label_source: n}` (from `labels.csv`). The markdown gains a "Sessions per account" table and a "Label source" line; the human line reads `human: N typed sessions (deploy M, intruder K) on D day(s); target 20+ on ≥ 3 days, ≥ 5 from deploy`.

- [ ] **Step 1: Write the failing tests:** `test_targets_three_classes` (`set(TARGETS) == set(CLASSES)` and the values above); `test_by_user_and_label_source` on a temp `labels.csv` with one row per `label_source` value.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement**, then `python victim/dataset_stats.py`. Expected `docs/dataset.md`: 128 sessions; script 81, human 0, ai_agent 47; label sources `ledger` 90, `ledger:owner_jobs` 38.
- [ ] **Step 4: Run** the full suite. Expected: OK.
- [ ] **Step 5: Commit** `Block 3: dataset stats on three classes, per account and label source (I7)`.

### Task 7: Deploy, live check, close

- [ ] **Step 1:** `bash deploy/lab-check.sh` → exit 0. `bash deploy/deploy-victim.sh` → every checksum equal, victim suite OK.
- [ ] **Step 2:** The student picks the intruder password. On the victim: `SKYNET_INTRUDER_PW=… sudo -E bash ~/sentinelai/deploy/install-capture.sh install`, then `sudo bash ~/sentinelai/deploy/install-bait.sh`. Check `sudo sshd -T -C user=intruder,host=x,addr=192.168.56.20 | grep -i forcecommand` → `forcecommand /usr/local/bin/skynet-record-shell`; the same with `user=kali` → no skynet forcecommand.
- [ ] **Step 3: Live D1 check.** The student, from the desktop, with no ledger: `ssh intruder@192.168.56.10`, types `ls`, `whoami`, `exit`. Copy the recordings: `scp -r kali@192.168.56.10:/var/log/skynet-sessions <scratch>/rec`; run `python victim/label_sessions.py --rec-dir <scratch>/rec --fixtures "victim/logs/sessions/*.json" --out victim/logs/sessions`. Expected: the new session is in `labels.csv` as `human,account,lab` with empty `run_id`; H1 and the flush check printed as excluded; `test_migration_keeps_every_v1_session` still OK. The student decides whether this session stays as the first `human` row or goes into `excluded.csv` ("Block 3 live check").
- [ ] **Step 4:** `python victim/dataset_stats.py`; full suite OK.
- [ ] **Step 5: Close.** `docs/dev/self-review-2026-12-02.md`: mark D1, D2, I24, I25, H1 `FIXED <commit>`; I7 `targets restated <commit>; sample size MOVED to blocks 4, 5`. Master plan: tick Block 3 with a link to this plan. Notebook "Block 3 result (date)": migration counts, the leak check's planted-leak failure, the `operator.json` note (format migration with 2 classes present, not a result), the rule "connection tests use the `kali` account, never a lab account", the two `sshd -T` lines, the live session's `labels.csv` row. Commit `Block 3 closed: three classes, labels by account`.

**Done when** (master plan): full suite green on the new classes; `labels.csv` regenerated with no lost session except H1 and the decided exclusions (`test_migration_keeps_every_v1_session`); a plain `ssh intruder@victim` session is labelled `human` with no ledger (Task 7 Step 3).

## Self-review (anti-shortcut checklist)

- Every finding ID has a task and a check that fails without the fix (table above); the A1 and leak checks are each shown failing on purpose (Task 3 Step 2, Task 4 Step 2).
- No finding is fixed by documentation alone.
- Every "update" step names what changes (values, names, test names).
- Live evidence: Task 7 Steps 2–3 (`sshd -T` output, a real `intruder` session labelled without a ledger).
