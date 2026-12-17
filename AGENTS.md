# Contribution rules (humans and agents)

This repository is largely written with agents. These rules apply to everyone.

## Before coding

- Read `docs/architecture.md` and `docs/security/invariants.md`.
- An architecture decision, a new capability or a weakened invariant requires an **ADR**
  (`docs/adr/`, copy `0000-modele.md`). ADRs are not rewritten: write a new one that supersedes
  the old one.

## Structure rules

- Respect the layers. `scripts/check-layering.sh` must pass.
- **Plugins do no direct I/O**: only through `CapSet`.
- **The server executes nothing.**
- **No write operation** in `raidee-caps`, the plugins or the raidlet.
- No relative-path dependency outside the repository, no code copied from another repository
  (ADR 0005). Extract a shared building block into a versioned repository.
- No `unsafe` (lint `deny`). No `unwrap()` outside tests.

## Security rules

- Everything that touches `raidee-caps`, mission verification, redaction or audit is
  **security code**: small, commented with what it prevents, tested, reviewed.
- Every new tool or capability comes with its **attack cases** (what must work, what must be
  refused and stay without effect).
- When in doubt: refuse (fail-closed).

## Scope

- Follow `docs/roadmap.md`. A feature outside the current stage waits.
- No home-grown intrusion detection (ADR 0006).

## Before pushing

```sh
nix develop -c make ci     # rustfmt --check, clippy -D warnings, tests, layers, chart lint
```

## Language

Documentation in English (ADR 0017). Code comments in French; code identifiers in English.
