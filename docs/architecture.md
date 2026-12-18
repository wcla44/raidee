# raidee architecture

raidee lets an agent (Claude Code, Codex…) **diagnose sensitive production systems without side
effects**: Linux nodes, k8s clusters, SQL databases, Redis, logs. These systems are reachable
directly, or behind a bastion with a protocol break.

> Guiding principle: **the environment is the policy.** We do not try to guess whether a command
> is dangerous. We run in an environment where the danger does not exist, and we add to it only
> read capabilities that are reviewed and enumerable.

## Concepts

| Concept | Definition |
|---|---|
| **Target** | A system to diagnose: a node, a cluster, a database, a Redis. Identified by a unique name within its raidlet. |
| **Capability** | An elementary, read-only access to the world, with its own policy: `vfs`, `journal`, `net-probe`, `http`, `metrics-ro`, `logs-ro`, `alerts-ro`, `sql-ro`, `redis-ro`, `k8s-ro`, `exec-diag`. Implemented in `raidee-caps`. **This is the security boundary.** |
| **Tool** | A typed command (`logs`, `sockets`, `probe`, `k8s`, `sql`…) built *only* on capabilities. Declares a `ToolSpec`: bounded arguments, required capabilities, maximal effect (`read` or `probe`). |
| **Plugin** | A set of tools from the same domain, compiled into the raidlet, or an **out-of-tree** WASM module declared in `raidlet.toml` (ADR 0024). |
| **Sandbox** | wasmux: busybox and jq in WASM, with no network and no syscalls to the host. The target's `vfs` is mounted read-only inside it, and the tools are commands there. It is the "glue" that lets tools be composed (`logs … \| grep \| awk \| sort`). |
| **Ring** | `sandbox`: WASM, automatic, safe by construction. `native`: arbitrary binary in the `diag` kernel profile, subject to approval. |
| **Raidlet** | The process that serves one or more targets. It verifies and runs missions, audits, redacts, and produces snapshots and findings. |
| **Mission** | A script, for one target, in one ring. Signed by the server, addressed, short-lived, single-use. |
| **Server** | The single point between harnesses and raidlets: identity, policy, routing, signing, audit, human approvals. Executes nothing. |
| **Harness** | The agent and its tooling. It talks to the server through **a single** MCP server. |

## Overview

```
 harness (Claude Code, Codex…)
      │  MCP: targets · run · snapshot · findings
      ▼
 raidee-mcp ──► raidee-server   identity · policy (principal, target, capability) · routing
                    │         mission signing · audit · approvals (native ring)
                    │
        ┌───────────┴─────────────────────────────┐
        │ outbound stream from the raidlet (TLS)   │ session through the bastion (stdio)
        ▼                                          ▼
 raidlet @ node-a                         raidlet @ zone-x
  └ target node-a                            ├ target k8s-prod-1   [k8s-ro]
     [vfs, journal, sys, net-probe]          ├ target pg-billing   [sql-ro]
                                             └ target redis-cache  [redis-ro]

 In the raidlet, for each mission:
   verify (signature, recipient, expiry, nonce, local policy)
     → target sandbox (wasmux): shell glue + granted tools
         → tools → capability handles → capability policy → the world (read)
     → redaction → chained audit → result
```

### Where raidlets run

- **Node** (reading files, `/proc`, journal): raidlet **on** the machine.
- **k8s cluster, database, Redis**: raidlet wherever the API is reachable (pod in the cluster,
  machine in the zone). One raidlet can serve several targets.
- **Zone behind a bastion with a protocol break**: the server opens a session *through* the
  bastion and speaks the protocol over stdio. The bastion authenticates, records and attributes the
  session, and its recordings stay readable since the protocol is JSON Lines.

### Isolation between targets

Each target has its own sandbox and its own `CapSet`. A mission on `k8s-prod-1` cannot reach the
credentials of `pg-billing`, even if both targets are served by the same process.

## Observability: metrics, log sinks, alerts

This is often where a diagnosis starts: the alert gives the time and labels, the metrics and
centralized logs give the context, and then we drill down to the node, the pod or the database.
raidee plugs into it in **both directions** ([ADR 0008](adr/0008-observabilite.md)).

### Reading: targets like any other

| Capability | Backends | Allowed endpoints | Never |
|---|---|---|---|
| `metrics-ro` | Prometheus, Thanos, Mimir (tenant header `X-Scope-OrgID`, bearer or basic auth), VictoriaMetrics (Prometheus API) | `query`, `query_range`, `series`, `labels`, `metadata`, `targets`, `rules` | `/api/v1/admin/*` (series deletion), `/-/reload`, `/-/quit` |
| `logs-ro` | Loki; OpenSearch / Elasticsearch | Loki: `query`, `query_range`, `labels`, `series`. OpenSearch: `_search`, `_count` on allowed index patterns | deletion, `_delete_by_query`, `flush`, scripts |
| `alerts-ro` | Alertmanager; Grafana alerting | alerts, silences, status, via GET | **creating a silence**: it is a write, and it hides an outage |

The tools of the `obs` plugin: `promq`, `logq`, `alerts`. They output JSON Lines, to be composed with `jq`:

```sh
alerts --match severity=critical | jq -r '.labels.instance'
promq 'rate(node_cpu_seconds_total{mode="iowait",instance="node-a:9100"}[5m])' --range 2h --step 1m
logq '{host="node-a"} |= "I/O error"' --since 2h --limit 200
```

**A query that is too heavy is a side effect**: it overloads the backend. Each capability
therefore caps the cost (maximum window, minimum step, number of series or lines, timeout,
concurrency per mission). Tokens are read-only (Viewer) and held by the raidlet. An "obs" raidlet
runs close to the backends, in the zone or on the server side for central stacks. A possible
option: go through Grafana's datasource proxy with a single Viewer account, with the same endpoint
list.

### Inbound: alerts trigger a pre-diagnosis (v4)

```
Alertmanager / Grafana ── webhook (authenticated) ──► server /hooks/<source>
                                                     │ deduplication (fingerprint), rate limit
                                                     │ routing: labels → targets (configuration)
                                                     ▼
                                       pre-diagnosis missions, read-only (sandbox ring)
                                       metrics and logs around the alert time, state diff
                                                     │
                                                     ▼
                                       finding + message to the on-call channel or the ticket
```

The *labels → targets* routing is raidee's **topology**: `instance=node-a:9100` → target
`node-a`, `cluster=prod-1,namespace=payments` → `k8s-prod-1`, `job=postgres-billing` →
`pg-billing`. Nothing is ever sent back to prod: no alert acknowledgement and no silence.

### Databases: `sql-ro` (PostgreSQL)

The `sql` tool (`sql query`, `activity`, `locks`, `tables`, `databases`, `settings`,
`replication`) reads a PostgreSQL database through the `sql-ro` capability
([ADR 0023](adr/0023-capacite-sql-ro.md)). Five independent layers keep it read-only: a
`READ ONLY` transaction that is always rolled back; a single statement from a read family
(extended protocol, lexer, execution as a subquery); bounded cost and output; a check of the
database role at every connection, which refuses a role able to bypass `READ ONLY` (superuser,
write grants, `pg_signal_backend`, `SECURITY DEFINER`, dblink…); and a destination fixed by the
target's configuration.

```sh
sql locks
sql query "SELECT state, count(*) FROM pg_stat_activity GROUP BY 1" --json | jq -c .
```

## Layers and dependency rules

```
                 raidee-proto        (protocol types: leaf, no I/O)
                 ▲    ▲    ▲
     raidee-plugin-api  │    │       (SDK: Tool, Plugin, capability handles)
      ▲      ▲    ▲    │    │
 plugins/*   │  raidee-caps  │       (security boundary: only I/O to the target)
      ▲      │    ▲         │
      │  raidee-sandbox      │       (wasmux: glue + tools as commands)
      │      ▲    │         │
      └── raidlet ┘        │       (raidlet binary)
                         raidee-server ◄── raidee-mcp   (execute nothing)
```

| Rule | Reason | Checked by |
|---|---|---|
| `raidee-proto` depends on no raidee crate | stable, shared protocol | `scripts/check-layering.sh` |
| plugins depend only on `raidee-plugin-api` | a plugin acts on the world only through its capabilities (I6) | `check-layering.sh` + clippy `disallowed-methods` (`plugins/clippy.toml`) |
| `raidee-plugin-host` depends neither on `raidee-caps`, nor on `raidee-trust`, nor on the sandbox; the server and the CLI do not depend on it | out-of-tree plugins receive their capabilities per mission, they cannot build any (I6) | `check-layering.sh` |
| `raidee-server` and `raidee-mcp` depend neither on `raidee-caps`, nor on the sandbox, nor on the plugins | the server **executes nothing** (I2) | `check-layering.sh` |
| only `raidee-caps` and `raidlet` perform I/O to the target | a single surface to review | review + `check-layering.sh` |
| no relative-path dependency outside the repository | copies diverge | ADR 0005 |

## Plugin system

Three levels, from most to least sensitive. Details in [plugins.md](plugins.md).

1. **Capabilities** (`crates/raidee-caps`): few in number, reviewed as security code. Adding one
   requires an ADR and attack cases.
2. **Tools and plugins** (`plugins/*`): in Rust, compiled into the raidlet. They use only
   capability handles, which the lint and the dependency graph check. Normal review, but each
   tool comes with its attack cases.
3. **Guest programs** (WASM in the sandbox): busybox, jq, then analyzers. They touch nothing, so
   no security review is needed.

**Out-of-tree plugins** ([ADR 0024](adr/0024-plugins-hors-arbre-wasm.md)): third-party tools,
written in other repositories with the guest SDK (`crates/raidee-plugin-guest`), built as WASM core
modules (no WASI) and declared in `raidlet.toml` with a pinned SHA-256. `raidee-plugin-host` loads
them with wasmi and wraps each tool as an ordinary `Tool`. A module may import only the host's
capability dispatcher (`raidee:v1`), so invariant I6 holds **by construction**: a call is served
only for a capability the tool declared AND the target grants, then under that capability's
policy. Fuel, memory, output and call budgets bound each call; each call gets a fresh instance.

Per-system verb recipes (read or write) will feed the `ToolSpec`s of the k8s, sql and redis
plugins.

## MCP surface

| Tool | Role |
|---|---|
| `targets(filter?)` | visible targets, their capabilities, their tools, their state (degraded?) |
| `alerts(filter?)` | current alerts, aggregated across alerting sources, with the target associated by the topology |
| `run(target, script, ring?)` | runs a script; `native` triggers a human approval |
| `snapshot(target, diff_since?)` | target state, or what has changed |
| `findings(since?)` | proactive findings from the raidlets |

In the sandbox, the agent discovers tools with `tools` and `<tool> --help`.

## Shared building blocks

No fork, no rewrite ([ADR 0003](adr/0003-nouveau-depot.md)). A building block is **extracted**
into a shared, versioned repository when raidee needs it: secrets and the chained audit (v1), the
escalation channels (`native` ring), the policy and scopes (v1+).

## Repository layout

```
crates/
  raidee-proto        protocol (types, JSON Lines) — leaf
  raidee-plugin-api   SDK: Tool, Plugin, capability handles
  raidee-caps         capabilities: THE security boundary
  raidee-sandbox      wasmux: shell glue + tools as commands
  raidee-plugin-host  out-of-tree plugins: WASM modules (wasmi), I/O only through the CapSet
  raidee-plugin-guest guest SDK for out-of-tree plugins (wasm32, own workspace)
  raidee-cli-kit      foundation of the three CLIs (options, colors, output, exit codes, completion)
  raidlet           `raidlet` binary (close to the targets, read-only)
  raidee-server       the central server, library run by `raidee server` (executes nothing);
                     storage on SQLite (default; encrypted and replicated to S3, ADR 0026)
                     or PostgreSQL (ADR 0022)
  raidee-cli          `raidee` binary: the CLI, and `raidee server` (ADR 0020)
  raidee-executor     `raidee-executor` binary (privileged executor of approved writes, root)
  raidee-mcp          MCP facade (to be merged into the server, /mcp)
plugins/             sys, logs, net, obs, files, k8s, sql — tools built on the SDK
deploy/              systemd/, helm/raidlet/, compose/, bastion/ — templates embedded in the binaries;
                     postgres/ — the server's PostgreSQL migrations (sql-migrate), embedded too
brand/               logo, mark, raidlet pictogram
docs/                architecture, cli, deploy, brand, protocol, config, security, ADRs
examples/            example configurations; plugins/hello: an out-of-tree plugin
tests/               redteam/ end-to-end attack suites; plugins/ WAT modules for the plugin host
scripts/             check-layering.sh, pg-test.sh (storage tests on a throwaway PostgreSQL)
spike/               native spike (systemd + Landlock) and its attack suite
```

## Documentation

| Where | What |
|---|---|
| `docs/architecture.md` | this document: concepts, layers, rules |
| `docs/adr/` | architecture decisions, one per file, numbered, never rewritten (they are superseded) |
| `docs/security/invariants.md` | what must **always** be true, and how it is checked |
| `docs/security/threat-model.md` | attackers, assets, scenarios |
| `docs/protocol.md` | message format |
| `docs/plugins.md` | writing a tool or a plugin, adding a capability |
| `docs/config.md` | configuring a raidlet and its targets |
| `docs/roadmap.md` | build order and exit criteria |
| `docs/cli.md` | the three CLIs: commands, options, output, colors, completion, configuration |
| `docs/deploy.md` | deploying: server, enrollment, in-cluster raidlet (Helm), SSH, obs, bastion |
| `docs/brand.md` | name, mark, colors, typography, tone |
| `AGENTS.md` | rules for contributors, humans and agents alike |
| rustdoc | each crate documents its role and rules at the top of `lib.rs` |
