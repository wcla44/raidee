# 0011 — Configuration through presets, embedded templates, JSON schema

- **Status**: accepted
- **Date**: 2026-12-16

## Context
The environment must be safe **and** simple: about ten commands for 7 raidlets, without writing
configuration by hand. Hand-written configuration is the leading source of errors, and of
security holes.

## Decision
- **Presets** (`node`, `k8s`, `grafana`, `graylog`, `postgres`…): each one grants **the minimum**
  (read capabilities, masks, caps). `preset show` displays exactly what it grants.
- **Generated, commented TOML** (`init`, `install`), with `#:schema` and a **JSON schema** produced
  from the Rust types.
- **Deployment templates** in `deploy/` (systemd, Helm, compose, bastion): single source,
  **embedded in the binaries** (`gen`, offline `install`), tested in CI.
- **Token-based enrollment** (URL + fingerprint + single-use secret): a single copy-paste establishes
  mutual trust.
- Settings precedence: option > environment variable > file > default.

## Consequences
A new target type comes with its preset and its templates. The Helm chart and
`raidlet gen k8s` share the same values format.
