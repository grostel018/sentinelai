# SentinelAI — Detection evaluation

Held-out synthetic dataset (seed 2, not used in training): 240 attack groups, 240 benign groups. Each group is one source IP's activity in a time window.

| model  | precision | recall | FPR | F1 | TP | FP | FN | TN |
|--------|-----------|--------|-----|----|----|----|----|----|
| rules  | 1.00 | 1.00 | 0.00 | 1.00 | 240 | 0 | 0 | 240 |
| ml     | 0.91 | 0.93 | 0.10 | 0.92 | 222 | 23 | 18 | 217 |
| fused  | 0.91 | 1.00 | 0.10 | 0.95 | 240 | 23 | 0 | 217 |

- **rules**: the production rule detector (thresholds in config.toml).
- **ml**: Isolation Forest on per-IP features, trained on benign traffic only.
- **fused**: rules OR ml — the prototype's combined verdict. ML is advisory; a block is still triggered by rules only (see ADR-002).

Reproduce: `python3 victim/ml_train.py && python3 victim/evaluate.py`.
