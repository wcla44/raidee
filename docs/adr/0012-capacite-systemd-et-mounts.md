# 0012 — `systemd` capability and `vfs.mounts()` operation

- **Status**: accepted
- **Date**: 2026-12-16

## Context
Diagnosing a node requires the state of services and disk usage. No file read provides them
reliably: unit state comes from systemd (via D-Bus); free space comes from `statvfs`. Inside the
sandbox, `df` sees wasmux's virtual mounts.

## Decision
- **`systemd`**: new capability. It runs `systemctl` with an argv built by the
  capability. Only `list-units` and `show` (closed list of properties) can be produced. Unit
  names are validated (no leading `-`, no space or wildcard) and preceded by `--`.
  `start`, `stop`, `restart`, `kill` or `set-property` have no code path.
- **`vfs.mounts()`**: returns the mounts and their `statvfs`, with no path parameter. It only
  reveals sizes, never content. It reads `/proc/1/mounts` (the host) when possible, otherwise
  the raidlet's view, deduplicated and flagged as such.
- A tool named like a busybox applet cannot replace it (the shell runs its applets
  internally): tools have distinct names (`procs`, not `ps`).

## Consequences
The fixed-argv executor (`raidee-caps::exec`) is shared by `journal` and `systemd`. Every
new native capability will go through it, with a test showing that no mutating argv can
be produced.
