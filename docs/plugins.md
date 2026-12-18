# Plugins, tools and capabilities

## The three levels

| Level | Where | Who can write them | Review | What it can do |
|---|---|---|---|---|
| **Capability** | `crates/raidee-caps` | maintainers | **security** + ADR + attack cases | access the world, read-only, under its policy |
| **Tool / plugin** | `plugins/<domain>` | contributors | normal + attack cases | combine capabilities, format, filter |
| **Out-of-tree plugin** | WASM module, your repository | anyone | none by raidee (I6 by construction) | same as a tool, only through its declared capabilities |
| **Guest program** | WASM in the sandbox | anyone, including the agent | none (touches nothing) | transform text |

## Writing a tool

1. Pick the plugin for the domain (`plugins/sys`, `plugins/logs`, `plugins/net`, `plugins/sql`…) or create one
   (`cargo new --lib plugins/<name>`, single dependency: `raidee-plugin-api`).
2. Write the **`ToolSpec`** first: it is the reviewed contract.
   - **Bounded arguments**: pattern, capped duration, bounded integer or closed list. Never a
     free-form path or URL: go through the capability, which applies the target's policy.
   - **Required capabilities**: the tool appears only if the target grants them.
   - **Maximal effect**: `read` or `probe`.
   - **Output**: text, and JSON Lines with `--json` if possible (for `jq`).
3. Implement `Tool::run` **only** with `CapSet`. No `std::fs`, `std::net` or `std::process`:
   clippy rejects them (`plugins/clippy.toml`).
4. Add **attack cases**: what the tool must reject (path traversal, disallowed destination,
   out-of-bounds argument) and what it must allow.
5. Document the tool in the plugin's rustdoc. Its `--help` is generated from the `ToolSpec`.

## Adding a capability

Rare and sensitive. It requires:
- an **ADR**: need, alternatives, policy applied, possible side effects even in read-only mode;
- the handle (trait) in `raidee-plugin-api` and the implementation in `raidee-caps`;
- a per-target configurable policy (`docs/config.md`), **restrictive by default**;
- attack cases in the conformance suite.

Examples of pitfalls specific to "read-only" capabilities:
- `/proc/kmsg` is consumed when read;
- opening `/dev/watchdog` can reboot the machine;
- an HTTP GET can have effects;
- a `SELECT` can call a function that writes, kill a session or read a server file, hence the `READ ONLY` transaction **and** the verified read-only account on the server side (`sql-ro`, ADR 0023);
- a Redis command: use the `readonly` flags published by the server.

## Writing an out-of-tree plugin

An **out-of-tree plugin** is a set of tools written in your own (private) repository, built into a
WASM module, and declared in `raidlet.toml`: no fork, no recompiled raidlet
([ADR 0024](adr/0024-plugins-hors-arbre-wasm.md)). The module has **no I/O of its own**: it may
import only the two functions of the host (`raidee:v1`), so invariant I6 holds by construction, not
by lint. A module that imports anything else (WASI, `env`…) is refused at load.

### 1. The crate

A `cdylib` that depends on the guest SDK by git tag (never by a path outside your repository,
ADR 0005). `examples/plugins/hello` is a complete example.

```toml
[lib]
crate-type = ["cdylib"]

[dependencies]
raidee-plugin-guest = { git = "https://github.com/<org>/raidee", tag = "v0.5.0" }

[profile.release]
opt-level = "s"
lto = true
panic = "abort"
```

```rust
use raidee_plugin_guest::{Arg, Effect, Invocation, Manifest, Output, Plugin, Result, ToolDef, caps, export_plugin};

struct Acme;
impl Plugin for Acme {
    fn manifest() -> Manifest {
        Manifest::new("acme", env!("CARGO_PKG_VERSION")).tool(
            ToolDef::new("acme-health", "Health of the acme service", Effect::Probe)
                .cap("net-probe")
                .arg(Arg::str("host", "[a-z0-9.-]{1,253}").required()),
        )
    }
    fn run(inv: &Invocation) -> Result<Output> {
        let ms = caps::tcp(inv.get("host").unwrap_or_default(), 8443, 2000)?;
        Ok(Output::text(format!("up ({ms:.0} ms)\n")))
    }
}
export_plugin!(Acme);
```

- The manifest name must be the name you declare in `raidlet.toml`.
- Tool names: `[a-z][a-z0-9-]{0,31}`, prefixed by the plugin name by convention. A name that
  shadows a built-in tool or a sandbox program (`grep`, `ps`, `logs`…) is refused.
- Same rules as for built-in tools: bounded arguments (pattern ≤ 256 characters, bounded
  integer, capped duration, closed list), effect `read` or `probe`, declared capabilities.
- Capabilities: `vfs`, `journal`, `systemd`, `net-probe`, `http`, `metrics-ro`, `logs-ro`,
  `alerts-ro`, `k8s-ro` (helpers in `raidee_plugin_guest::caps`). A tool can call **only** the
  capabilities it declares, and appears only on targets that grant all of them; each call then
  goes through the capability's policy, exactly as for a built-in tool.
- The module has no clock: `Invocation::now` carries the host's time (Unix seconds).
- Arguments are validated by the host before your code runs; errors returned by `run` become
  `stderr` and exit code 1 (2 for a bad argument).

### 2. Build and pin

```sh
cargo build --release --target wasm32-unknown-unknown
sha256sum target/wasm32-unknown-unknown/release/acme.wasm
```

In this repository: `make plugin-example` builds the example and prints its hash.

### 3. Declare

```toml
[plugin.acme]
path = "/opt/raidee/plugins/acme.wasm"
sha256 = "<64 hex characters>"

[target.node-a]
kind = "node"
caps = ["vfs", "net-probe"]
plugins = ["acme"]
```

The raidlet reads the module, checks its SHA-256 **before** parsing it, and validates it. Any
problem (missing file, wrong hash, refused import, invalid manifest, reserved name) makes it
**refuse to start**, with the reason: `raidlet config validate` reports it too. The plugin's
tools then appear in `tools` with their provenance (`… (plugin acme 1.0.0)`), and every mission
that calls one records the plugin, its version and its hash in the raidlet's audit
(`plugin_calls`, including refused capability calls).

### Limits

| Limit | Value | Beyond |
|---|---|---|
| fuel per call (≈ WASM instructions) | 10⁹ (≈ 2 s) | tool error "fuel exhausted" |
| linear memory | 64 MiB | `memory.grow` fails (allocation error in the guest) |
| module size | 16 MiB | refused at load |
| manifest | 64 KiB, 32 tools, 16 arguments per tool | refused at load |
| stdout / stderr | 1 MiB each | truncated, with a marker |
| output transport | 8 MiB | tool error |
| capability calls per call | 64 | `cap_call` returns -2 (`Error::Budget`) |
| capability request / response | 64 KiB / 4 MiB | refused / `too_large` |

Each call runs in a **fresh instance**: no state survives between calls, missions or targets. A
trap in the guest (panic, out-of-bounds access) is a tool error; the raidlet keeps serving.
