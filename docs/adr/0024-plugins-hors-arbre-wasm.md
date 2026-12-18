# 0024 — Out-of-tree plugins as WASM core modules, I/O only through capabilities

- **Status**: accepted
- **Date**: 2026-12-18

## Context
Teams need "unofficial" tools: diagnostics for an in-house service, a custom health endpoint, a
private naming convention. They live in private repositories, are not reviewed by raidee's
maintainers, and must not require recompiling or forking the raidlet.

Today a plugin is a Rust crate compiled into the raidlet, and invariant I6 ("a plugin acts on the
world only through its capabilities") is checked by the dependency graph and a clippy lint
(`disallowed-methods`). Both only hold for code that goes through raidee's own CI. Compiling a
private crate into the raidlet would give it the full power of the process: `std::fs`,
`std::net`, `std::process`, `unsafe`, a build script. A lint in a repository we do not control
guarantees nothing.

ADR 0002 deferred WASM plugins "until we need unreviewed plugins". We need them now.

## Decision
An out-of-tree plugin is a **WASM core module** (`wasm32-unknown-unknown`, no WASI) loaded by
the raidlet and run by `wasmi`, the interpreter already embedded through wasmux. I6 holds **by
construction**: the module may import only the two functions of the host module `raidee:v1`
(`cap_call`, `cap_read`); any other import (`wasi_snapshot_preview1`, `env`…) refuses the module.
It has no files, no network, no clock, no processes: it computes, and asks the host for the rest.

**ABI v1** (JSON over a single dispatcher, details in `crates/raidee-plugin-host/src/lib.rs`):
- exports: `memory`, `raidee_abi_version() -> i32` (= 1), `raidee_alloc(len) -> ptr`,
  `raidee_plugin() -> i64` (manifest JSON, packed `ptr << 32 | len`), `raidee_run(ptr, len) -> i64`
  (input `{"tool", "args": [[name, value]…], "now"}`, output `{"stdout", "stderr", "exit"}`);
- imports: `cap_call(ptr, len) -> i32` sends `{"cap", "op", …}` and returns the response length
  (or `-1` bad request, `-2` call budget exhausted); `cap_read(ptr, len) -> i32` copies the pending
  response `{"ok": true, "result": …}` / `{"ok": false, "error", "message"}`.
- `cap_call` does nothing itself: it suspends the guest (wasmi resumable call); the host executes
  the request against the mission's `CapSet` and resumes the guest with the length. No borrowed
  capability handle is ever stored in the interpreter's state.

**What the host enforces** (`raidee-plugin-host`, security code):
- a capability call is served only if the tool **declared** the capability in its manifest AND
  the target **grants** it; then the capability applies its own policy, as for built-in tools.
  Refusals are returned to the guest and audited;
- the manifest is validated before any tool appears: names `[a-z][a-z0-9-]{0,31}`, no shadowing
  of a built-in tool or a sandbox program (`grep`, `ps`, `logs`…), effect `read`/`probe` only,
  closed list of capabilities, argument patterns of bounded length and compiled size, bounded
  strings without control characters, bounded tool and argument counts; the manifest name must
  equal the name declared in `raidlet.toml`;
- arguments are validated by the host (`parse_args` against the manifest) **before** the guest
  runs; the guest receives only validated values;
- limits: fuel per invocation (CPU), maximum linear memory, module size, manifest size, number
  of tools, output size (truncated, then refused beyond the transport cap), number and size of
  capability calls; a guest trap is a tool error, never a raidlet crash; no `start` function;
- a **fresh instance per invocation**: nothing survives from one mission or target to the next.

**Declaration and integrity**: `[plugin.<name>] path, sha256` in `raidlet.toml`, and
`plugins = [...]` per target. The raidlet reads the file once, checks the SHA-256 of those bytes
**before** parsing them, and parses the same bytes (no window between check and use). Any
problem — missing file, wrong hash, refused import, invalid manifest, reserved name — makes the
raidlet **refuse to start** (`serve`, `exec`, `selftest`, `config validate` all fail with the
reason). We chose this over a per-target "degraded" state: the pin is the admin's statement of
what runs; if it does not hold, nothing about the raidlet's tool set can be trusted, and a loud
failure is the fail-closed reading of I7. Plugin name, version and hash appear in the tool
summaries (`tools`, `targets`), in the startup log, and in the raidlet's audit entry of every
mission that called a plugin tool (`plugin_calls`, with denied capability calls).

**Guest SDK**: `crates/raidee-plugin-guest` (manifest builders, `export_plugin!`, typed capability
helpers). It is excluded from the main workspace: it targets wasm32 and its ABI glue needs
`unsafe` (exports, raw pointers), confined to its `abi` module. That `unsafe` protects only the
guest from itself: the host treats guest memory as untrusted bytes. Out-of-tree plugins depend on
it by git tag (ADR 0005); `examples/plugins/hello` is a standalone example.

## Alternatives considered
- **Compile private crates into the raidlet** (a Cargo feature or a fork per team): no guarantee
  by construction, a build-time dependency on private code, one raidlet binary per combination.
- **WASM components with WIT** (what `docs/plugins.md` and the roadmap anticipated): typed
  interfaces are nicer, but wasmi does not support the component model, and adopting wasmtime
  would add a JIT and a second, much larger engine to the raidlet's trust boundary. The core-module
  ABI is small (two imports, five exports) and can be wrapped by a component adapter later; the
  version tag `raidee:v1` leaves room for that.
- **One import per capability operation**: more typed, but every new operation widens the ABI;
  a single JSON dispatcher keeps the boundary in one function that is easy to review and audit.
- **WASI with a virtual filesystem**: WASI's surface (clocks, random, sockets in preview 2) is
  exactly what we want to exclude, and preopens would duplicate the `vfs` policy.
- **Subprocesses in the kernel profile of the `native` ring**: real syscalls, a guarantee that
  depends on the kernel and the target (what ADR 0002 moved away from).

## Consequences
- Anyone can ship a diagnostic tool without touching raidee, and the worst a malicious plugin can
  do is what its declared capabilities allow on the targets that list it, under their policies.
  Granting a plugin to a target is still a decision of the raidlet's admin (local ceiling).
- Performance: an interpreter (~0.5 billion simple instructions per second in release). Fine for
  parsing and formatting; heavy computation belongs in a capability. The default fuel (10⁹) bounds
  one call to about two seconds.
- The ABI is versioned (`raidee_abi_version`, `raidee:v1`); a change that breaks it is a new
  version, and the host may support several.
- `http` is in the closed list of capabilities a plugin may declare, but no raidlet configuration
  grants it yet: tools that need it are absent everywhere until it is configurable.
- A new capability (`sql-ro`…) becomes available to plugins only when it is added to the host's
  closed list and dispatcher, with attack cases; until then a manifest that declares it is refused.
- The `wasm32-unknown-unknown` target is part of the dev shell and of the CI (`make plugin-example`).
