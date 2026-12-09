# SentinelAI

## Working rules

- **Web search before every major feature** (each plan task, new component, or new tool/library). Look for: how others built it, known pitfalls and bugs, current versions and their quirks. Write the useful findings (with source links) into `docs/lab-notebook.md` before coding. Why: it makes the work easier and avoids bugs others already hit.
- The lab VMs and lab accounts are disposable decoys: no hardening for their sake (see the plan's Global Constraints).

## Agent skills

### Issue tracker

Issues live in GitHub Issues on `grostel018/sentinelai` (use the `gh` CLI). See `docs/dev/agents/issue-tracker.md`.

### Triage labels

The five default labels: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/dev/agents/triage-labels.md`.

### Domain docs

Single-context: one `GLOSSARY.md` at the repo root (created when needed) plus the ADRs in `docs/adr/`. See `docs/dev/agents/domain.md`.
