# 0020 — Three binaries: `raidee` (CLI + server), `raidlet`, `raidee-executor`

- **Status**: accepted
- **Date**: 2026-12-17
- **Amends**: ADR 0010 (binary layout)

## Context
ADR 0010 shipped `raidee` (CLI), `raidee-server` and `raidlet`, and ADR 0015 added the privileged
executor `raidee-native`. Four binaries to build, publish, install and update. A single
all-in-one binary was considered and rejected (see below).

## Decision
- **`raidee`** carries the CLI and the central server: `raidee server …` (init, serve, admin,
  upgrade, gen…). Neither runs on production machines, and the server executes nothing (I2): having
  both in one file costs nothing in security and halves what operators install and update. The
  service, its directories, user and container image keep the name `raidee-server`
  (`raidee-server.service`, `/etc/raidee-server`, `ghcr.io/…/raidee-server`).
- **`raidlet`** stays a separate, minimal, read-only binary: it is the one deployed on every
  production machine.
- **`raidee-native` is renamed `raidee-executor`** (crate, binary, unit `raidee-executor.service`,
  socket `/run/raidee-executor/executor.sock`, state `/var/lib/raidee-executor`) and stays a
  separate binary: it runs as root.
- The dispatch is on the **first argument only** (`raidee server …`), in `raidee-cli`'s `main`.
- Releases carry three artifacts: `raidee`, `raidlet`, `raidee-executor`. `raidee server upgrade`
  and `raidee upgrade` replace the same `raidee` file.
- `scripts/check-layering.sh` forbids `raidee-cli` from depending on `raidlet` or
  `raidee-executor`, and `raidlet` from depending on `raidee-server` or `raidee-cli`.

## Alternatives considered
- **One binary for everything (`raidee agent`, `raidee executor`)**: rejected. It would load the
  server, the web UI, SQLite and the CLI into the process deployed on every production machine
  (against ADR 0010: the production binary stays minimal), and the write executor's code into the
  read-only raidlet's process (against I1 and the layering rule "no read component embeds the
  executor"). The root process would carry tens of megabytes of code it never needs. And "agent"
  would again be ambiguous with the AI agents (ADR 0009).
- **Keeping four binaries**: no security gain for the CLI/server split, and one more artifact.

## Consequences
- Breaking change for installations: `raidee-server` → `raidee server` in units and scripts;
  `raidee-native` → `raidee-executor` (binary, unit, socket path).
- A workstation that installs the CLI also has the server code (unused). Accepted: workstations
  are not production zones.
- Attack cases unchanged and still passing: `tests/redteam/upgrade.sh` (signed updates with the
  three artifacts), `inbox.sh`, `tokens.sh`, `audit.sh`.
