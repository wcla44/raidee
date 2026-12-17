# 0003 — New repository; extract shared building blocks on demand

- **Status**: accepted
- **Date**: 2026-12-16

## Context
An earlier single-owner agent server already covers part of the need (secrets, audit, escalation
channels, policy). But it is single-owner, runs the owner's CLIs on their machine, and carries
many unrelated features. raidee is multi-user, with remote raidlets and a policy per
(principal, target, capability).

## Decision
New repository. A building block of the earlier server (secrets, audit, escalation channels,
policy) is **extracted into a shared, versioned repository** when raidee needs it, and both
projects consume the same version.

## Alternatives considered
- Fork: carries over the single-owner assumptions and creates two diverging copies.
- Complete rewrite: throws away proven code.
- Immediate extraction: premature, and tends to end up linked by relative paths.

## Consequences
v0 imports nothing from the earlier server.
