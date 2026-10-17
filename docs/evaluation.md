# SentinelAI — Detection evaluation

Each group is one source IP's activity in a time window. Attacks are label 1, benign 0. ML is advisory: a block is decided by rules alone (ADR-002); the `fused` column is rules OR ml.

- **rules**: the production rule detector (thresholds in `config.toml`).
- **ml**: Isolation Forest on per-IP features, trained on benign traffic only.
- **fused**: rules OR ml.

## Scenario A — normal attacks (bursts, enumeration, web recon)

Held-out synthetic set (seed 2): 240 attack, 240 benign. These bursts are exactly what the rules target, so rules do very well and ML adds little.

| model  | precision | recall | FPR | F1 | TP | FP | FN | TN |
|--------|-----------|--------|-----|----|----|----|----|----|
| rules  | 1.00 | 1.00 | 0.00 | 1.00 | 240 | 0 | 0 | 240 |
| ml     | 0.91 | 0.93 | 0.10 | 0.92 | 222 | 23 | 18 | 217 |
| fused  | 0.91 | 1.00 | 0.10 | 0.95 | 240 | 23 | 0 | 217 |

## Scenario B — stealth: low-and-slow brute force (under the rule thresholds)

Synthetic set (seed 4): 120 slow-attack, 240 benign. Failures are spaced so no rule window ever fills. This is the case rules miss and ML is meant to catch.

| model  | precision | recall | FPR | F1 | TP | FP | FN | TN |
|--------|-----------|--------|-----|----|----|----|----|----|
| rules  | 0.00 | 0.00 | 0.00 | 0.00 | 0 | 0 | 120 | 240 |
| ml     | 0.87 | 1.00 | 0.07 | 0.93 | 120 | 18 | 0 | 222 |
| fused  | 0.87 | 1.00 | 0.07 | 0.93 | 120 | 18 | 0 | 222 |

**Reading it:** on normal bursts rules alone are enough. On stealth attacks the rules' recall collapses to 0.00 while ML holds at 1.00, so fusing them recovers the misses. That gap is the case for keeping the ML scorer.

Reproduce: `python3 victim/ml_train.py && python3 victim/evaluate.py`.
