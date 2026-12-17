# 0002 — WASM (wasmux) for the glue, native Rust for capabilities and tools

- **Status**: accepted
- **Date**: 2026-12-16

## Context
The native spike (`spike/`, systemd + Landlock profile) protects the host: 35 attack cases out of 36.
But the guarantee is obtained by subtraction and depends on the kernel, systemd and cgroups. We
discovered the holes one by one (`/dev/shm`, abstract sockets, `TasksMax`, `DynamicUser`) and the
network remained open. Commands make real syscalls there: a kernel flaw bypasses everything.

## Decision
- The **glue** (shell, grep, awk, sed, sort, jq) runs in **wasmux**: these are the real
  programs that models know, with no syscalls to the host, no network, identical on
  every target.
- **Capabilities** and **tools** are in **native Rust**, compiled into the raidlet.
- The raidlet process itself runs in the spike's kernel profile (defense in depth), and
  this same profile is used for the `native` ring.
- **No plugins as WASM components** as long as we don't need unreviewed plugins.

## Alternatives considered
- All native with kernel confinement: expressive, but the guarantee varies by target and is open to the network.
- Embedded mini-language (Rhai, Starlark): safe, but less well known to models than bash.
- WASM plugins from v0: complexity (WIT, components) with no real need.

## Consequences
The trust boundary shrinks to wasmtime plus `raidee-caps`. wasmux becomes critical code
(versioned dependency, ADR 0005). Native binaries stay in the `native` ring.
