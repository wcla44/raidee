# 0005 — Versioned dependencies, never relative paths or copies

- **Status**: accepted
- **Date**: 2026-12-16

## Context
Projects that depend on sibling repositories (`../other-repo`) do not build on their own, and
copied code diverges from upstream.

## Decision
Every dependency outside the repository is a **tagged git** dependency (or a published crate). No
`path = "../…"` outside the workspace, no copied code.

## Consequences
Shared repositories (wasmux, future extracted building blocks) publish versions.
