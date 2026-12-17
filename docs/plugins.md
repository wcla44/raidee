# Plugins, tools and capabilities

## The three levels

| Level | Where | Who can write them | Review | What it can do |
|---|---|---|---|---|
| **Capability** | `crates/raidee-caps` | maintainers | **security** + ADR + attack cases | access the world, read-only, under its policy |
| **Tool / plugin** | `plugins/<domain>` | contributors | normal + attack cases | combine capabilities, format, filter |
| **Guest program** | WASM in the sandbox | anyone, including the agent | none (touches nothing) | transform text |

## Writing a tool

1. Pick the plugin for the domain (`plugins/sys`, `plugins/logs`, `plugins/net`…) or create one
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
- a `SELECT` can call a function that writes, hence the `READ ONLY` transaction and the read-only account on the server side;
- a Redis command: use the `readonly` flags published by the server.

## Later: plugins as WASM components

To accept **unreviewed** plugins (third-party, generated), tools will be compiled into WASM
components. Capability handles become WIT imports: invariant I6 then holds by construction, and
the lint is merely an aid. Not before we need it
(ADR 0002).
