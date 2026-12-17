# 0009 — Component names: `raidlet` and `raidee-server`

> Update (2026-12-16): `raidilet` was renamed `raidlet`, which is shorter.

- **Status**: accepted
- **Date**: 2026-12-16

## Context
The working names were "satellite" and "broker". "broker" suggests a message intermediary;
"agent" would have been ambiguous with the AI agents (Claude Code, Codex) that use raidee.

## Decision
- `raidlet`: the daemon installed near the targets, which verifies and executes read-only
  missions. The name echoes `kubelet` (the local daemon driven by the control plane).
- `raidee-server`: the central point (identity, policy, routing, audit, approvals). It executes nothing.
- "Agent" always refers to the AI agent.

## Consequences
The crates are named `raidlet` and `raidee-server`. The protocol speaks of `raidlet` (field and
identifier `RaidletId`, messages `ToRaidlet` and `FromRaidlet`). The spike (`spike/`) keeps its
old names: it is a historical record.
