# Numbers pack

Every headline number used in the report, the slides and `defense-prep.md`, with the file it comes from and the one command that regenerates it. If a number is not in this table, it does not go on a slide. Values are copied from the generated results on 2026-12-09.

Regenerating commands (run on the desktop with the requirements installed):

- `OP` = `python victim/operator_train.py` (writes `docs/operator-results.md`, `docs/operator-results.json`, `docs/figures/operator_*.png`)
- `DS` = `python victim/dataset_stats.py --external victim/logs/external --strict` (writes `docs/dataset.md`)
- `BM` = `python victim/benchmark.py --inputs victim/logs/benchmark/2026-12-09 --out docs/benchmark` (writes `docs/benchmark.md`, `docs/benchmark.json`)
- `AI` = `python victim/ai_impact.py` (writes `docs/ai-impact.md`; synthetic study, see "Dropped" below)

## Main model (operator study, 3 classes, leave-one-group-out)

| Claim | Value | Source | Command |
|---|---|---|---|
| Deployed model | gaussian_nb (simplest that ties the best) | operator-results.md §1, §8 | OP |
| Macro F1 (deployed) | 0.952 [0.913–0.982] | operator-results.md §1 | OP |
| Accuracy (deployed) | 0.933 [0.877–0.976] | operator-results.md §1 | OP |
| ROC-AUC OvR (deployed) | 0.968 | operator-results.md §1 | OP |
| Per-class F1 (deployed) | human 1.000, script 0.936, ai_agent 0.921 | operator-results.md §1 | OP |
| Calibration (deployed) | mean confidence 1.000 vs accuracy 0.933; 11 of 11 errors at confidence >= 0.99; Brier 0.133, ECE 0.066 | operator-results.md §1 "Calibration of the probabilities" | OP |
| Automated-vs-human calibration (what blocks act on) | Brier P(auto) 0.000 | operator-results.md §1 | OP |
| "Tree models tie" (why not RF) | random_forest macro F1 0.939; diff vs gaussian_nb CI [-0.018, 0.073] | operator-results.md §1 | OP |
| Block threshold | 0.500 | operator-results.md §5 | OP |

## Generalisation (held out of training)

| Claim | Value | Source | Command |
|---|---|---|---|
| Held-out AI framework hackingBuddyGPT | called automation 50/51 [89.6–100.0 %], blocked by model 40/51 [64.7–88.7 %] | operator-results.md §4 | OP |
| Held-out AI framework mini-swe-agent | called automation 18/24 [53.3–90.2 %], blocked by model 23/24 [78.9–99.9 %] | operator-results.md §4 | OP |
| External bot set (Cowrie, held out) | scored by deployed kind | operator-results.md §6 | OP |
| External humans, Durand CTF (timing-only) | called human 626/839 [71.5–77.5 %] | operator-results.md §6 | OP |
| External humans, Švábenský (timing-only) | called human 345/352 [95.9–99.2 %] | operator-results.md §6 | OP |

## Safety (live policy replay, out of fold, two-key rule)

| Claim | Value | Source | Command |
|---|---|---|---|
| Lab typed humans blocked | 0/9 [0.0–33.6 %] | operator-results.md §10 | OP |
| Human error rate (nested, out of sample) | 0/9 [0.0–33.6 %] | operator-results.md §5, §10 | OP |
| Lab humans, every line pasted (stress test) | 1/9 [0.3–48.2 %] | operator-results.md §10 | OP |
| Lab ai_agent blocked | 61/75 [70.7–89.4 %] | operator-results.md §10 | OP |
| Lab script blocked | 34/81 [31.1–53.5 %] | operator-results.md §10 | OP |
| Reconnect stress (one-command connections) | 28/97 blocked per connection vs 95/97 per merged IP window (= unsplit) | operator-results.md §10 | OP |
| typed-4cmds (never trained on) | 0/1 blocked typed; 1/1 when fully pasted | operator-results.md §10 | OP |

## Dataset

| Claim | Value | Source | Command |
|---|---|---|---|
| Lab sessions | 165 | dataset.md | DS |
| AI frameworks / models | 2 frameworks (hackingBuddyGPT, mini-swe-agent) × 3 models | dataset.md | DS |
| Typed human sessions | 9, on 3 days, 3 from the deploy account | dataset.md | DS |
| ai_agent / script counts | ai_agent 75; script per dataset.md | dataset.md | DS |

## Benchmark (small lab pass, one run each)

| Claim | Value | Source | Command |
|---|---|---|---|
| fail2ban vs Skynet | fail2ban bans the hydra burst (10.4 s), blind to right-password bots/agent; Skynet blocks bot pty 3.4 s / exec 3.7 s / agent 13.5 s | benchmark.md (Attacks) | BM |
| Innocent typed sessions | 4/4 reviewed, never blocked | benchmark.md (Innocent sessions) | BM |
| A block ends the open session | before (drop only) 3/3 resumed after expiry; after (kill on) 3/3 closed, 0 commands after | benchmark.md (Block effect) | BM |

## Dropped claims (do NOT use as headlines)

| Claim | Status | Where it may appear |
|---|---|---|
| "57 % → 100 % of attacks blocked" | DROPPED (I8): measured on synthetic data whose generators match the rules | only in `docs/ai-impact.md`, labelled synthetic (AI); never in the report headline, slides or defense-prep |
| "Random forest is the best model" | DROPPED (I6): tree models tie within the CI | replaced by "tree models tie; gaussian_nb deployed as the simplest" |
