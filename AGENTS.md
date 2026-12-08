# Agent Instructions

## Agent skills

### Issue tracker

Issues live in GitHub Issues for `nicolasLuduena/midnight-decoding` (managed via the `gh` CLI). See `docs/agents/issue-tracker.md`.

### Triage labels

Canonical 5-role triage vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout (`GLOSSARY.md` and `docs/adr/` at the repo root). See `docs/agents/domain.md`.

### Verification

Protected fixtures/snapshots, untrusted-input decoder threat model (with `.opencodereview/rule.json`), and local/CI/Layer-B execution tiers. See `docs/agents/verification.md` (and gitignored `.agents/verification.local.md` for local models and remote targets).
