# 0017 — Rename `raidy` to `raidee`; documentation in English

- **Status**: accepted
- **Date**: 2026-12-17

## Context
The project was called `raidy`. It is renamed `raidee`. The documentation was written in French,
which limits who can read and review it.

## Decision
- Every occurrence of `raidy` becomes `raidee` (and `Raidy` → `Raidee`, `RAIDY` → `RAIDEE`):
  crates (`raidee-server`, `raidee-caps`, `raidee-trust`…), binaries, systemd units, Helm chart
  values and namespace, environment variables (`RAIDEE_*`), web UI, and the protocol and
  signature constants (`raidee-mission-v1`, `raidee-result-v1`, `raidee-auth-v1`,
  `raidee-release-v1`, join token prefix `raidee-join-`).
- `raidlet` keeps its name (it never contained `raidy`). ADR 0009 is otherwise unchanged:
  `raidy-server` now reads `raidee-server`.
- Existing ADRs were updated mechanically for the new name only; their decisions are unchanged.
- Documentation (README, `docs/`, ADRs, `testbed/`, `spike/`) is written in English from now
  on. Code comments and program messages stay in French for now.

## Alternatives considered
- **Keep the old signature domains and token prefix** for compatibility: rejected, the project is
  pre-1.0; keeping `raidy` in the wire format would leave
  the old name in the most durable place.
- **Translate code comments and program messages too**: deferred; it is a much larger change
  that touches security code and needs its own review.

## Consequences
- **Breaking change for deployed instances.** Components built before and after the rename do
  not interoperate: mission, result, authentication and release signatures use new domain
  separation strings, and old join tokens (`raidy-join-…`) are refused. Server, raidlets and CLI
  must be upgraded together, raidlets re-enrolled with new join tokens, and releases re-signed.
- Operators must rename: systemd units (`raidy-server.service` → `raidee-server.service`,
  `raidy-native.service` → `raidee-executor.service`), environment variables (`RAIDY_*` →
  `RAIDEE_*`), the CLI config directory and contexts, the Kubernetes namespace and images.
- The web UI screenshots showed the old name and were removed; they are to be regenerated.
