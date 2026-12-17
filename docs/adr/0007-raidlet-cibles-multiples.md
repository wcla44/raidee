# 0007 — A raidlet serves one or more targets, isolated from each other

- **Status**: accepted
- **Date**: 2026-12-16

## Context
A "node" target must be read from the inside. A k8s, SQL or Redis target is read remotely,
from its zone.

## Decision
The raidlet process is distinct from the configured target. A node raidlet serves its machine;
a zone raidlet serves several remote targets. Each target has its own sandbox and its own
`CapSet` per mission (I10).

## Consequences
The server routes to `(raidlet, target)`. Configuration is done per target (`docs/config.md`).
