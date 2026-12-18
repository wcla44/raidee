# Roadmap

Each stage has an **exit criterion**. The next one does not start before it is met.

| Stage | Content | Exit criterion |
|---|---|---|
| **v0** | WASM raidlet (wasmux wired in), `node` target: `vfs`, `journal`, `net-probe` capabilities; `logs`, `sockets`, `probe`, `http-get` tools; stdio transport; minimal server (routing, simple audit); MCP `targets` + `run` | the spike's attack suite, extended (`/proc/kmsg`, `/dev/watchdog`, FIFO, link to a secret, traversal), passes at 100%; 3 successful real diagnostics without the `native` ring |
| **v1** | **read-only observability**: `metrics-ro`, `logs-ro`, `alerts-ro`, `obs` plugin; signed missions (I4); multi-target zone raidlet | an incident replayed starting from an alert (alert → metrics → logs → node) without leaving the `sandbox` ring |
| **v2** | `k8s-ro`, `sql-ro`, `redis-ro` | a k8s incident and a database incident replayed end to end |
| **v3** | `snapshot` and diffs | `snapshot --diff` is the first useful call on N replayed incidents |
| **v4** | incoming alerts (Alertmanager/Grafana webhook) → pre-diagnosis; `findings` | a pre-diagnosis attached to a real alert, judged useful by the on-call |
| **done (ADR 0015)** | `native` ring: proposals inbox, human approval (CLI, web UI), raidlet groups and `off` / `human` / `danger` policies, privileged executor `raidee-executor` | `tests/redteam/inbox.sh`; attack tests for the raidlet and `raidee-executor` |
| **done (ADR 0024)** | out-of-tree plugins: WASM core modules (no WASI) loaded by the raidlet, pinned by SHA-256, I/O only through the target's capabilities; guest SDK and example | `tests/redteam/plugins.sh`; attack tests of `raidee-plugin-host` |
| **done (ADR 0026)** | server without volume nor database server: SQLite encrypted at rest (sqlite3mc) and continuously replicated to S3 (WAL shipping, generations, restore at startup, zero loss on SIGTERM) | `tests/redteam/replica.sh` (real S3: Garage); replication and encryption attack tests of `raidee-server` |
| **done (ADR 0027, 0028)** | missions bound to the raidlet's session (no replay after a reconnection or restart); hybrid post-quantum key exchange (P-384 + ML-KEM-1024) on every raidee link, classical refused | `tests/redteam/tls.sh`, `raidee_trust::tls` tests, raidlet session tests |
| **done (ADR 0029)** | hybrid post-quantum signatures (Ed25519 + ML-DSA-87) for missions, results, authentication, enrollment tokens and releases; in-band migration of existing keys | `tests/redteam/pq.sh` (real migration from v0.4.0); `raidee-trust` attack tests |
| **later** | approval signed by the human (personal key, WebAuthn) verified by `raidee-executor`; notification channels; plugins as WASM *components* (WIT) on top of the v1 ABI, if wasmi supports them | — |
| **never** | home-made intrusion detection (ADR 0006), write capabilities in the raidlet (I1) | — |

## Target test environment

Claude Code, raidee-server, **3 in-cluster raidlets** (k8s + internal monitoring + databases), **3 raidlets
on SSH servers**, **1 "obs" raidlet** (Grafana + Graylog). See `docs/deploy.md`.

| Milestone | What works at the end |
|---|---|
| **J1** ✓ | server (`init`, enrollment, signed missions, `/api/v1`, `/mcp`), `raidee` CLI (login, targets, run), raidlet `node` preset on the 3 SSH servers |
| **J2** ✓ | in-cluster raidlet (Helm chart, NetworkPolicy, `k8s-ro`, internal probes, `metrics-ro` and `alerts-ro` on internal monitoring, `sql-ro` and `redis-ro` if databases are present) |
| **J3** ✓ | "obs" raidlet: `grafana` and `graylog` presets; cross diagnosis metrics → logs → node or pod |

## J1 status (2026-12-16)

Done and verified on the testbed (`testbed/`, 3 nodes):
- `raidee server init`, token enrollment (single use, automatic or manual approval),
  pinned TLS, signed challenge bound to the certificate, signed missions and results, automatic reconnection;
- `raidee`: login, status, targets, describe, tools, run, sh, join-token, raidlet ls/approve/revoke,
  user, audit (including `--verify`), mcp stdio/install;
- `raidlet install --preset node`: configuration, key, enrollment, dedicated user, hardened unit;
- wasmux sandbox: `sysinfo`, `sockets`, `logs`, `probe` tools, then `disks`, `units`, `procs`,
  `files` (ADR 0012); redaction at the source;
- chained audit on both sides, cross-checked (the hash cited by the server exists on the raidlet);
- MCP: full session (initialize, tools/list, targets, run) via `raidee mcp stdio`;
- attacks: 37 end-to-end cases (`tests/redteam/j1.sh`) + replay, tampering, wrong
  recipient, expiry, native ring (raidlet tests).

Known limits:
- **wasmux generates `/proc/{meminfo,loadavg,uptime,stat,cpuinfo,mounts}` and `/proc/self`**: the
  host's are exposed under `/host/proc` (and summarized by `sysinfo`). To be fixed in wasmux: let
  a mounted `/proc` take precedence over the generated files;
- `raidlet stdio` (bastion mode), `snapshot`, `alerts`, `findings`, `approvals`, `policy`: not yet;
- `ring` TLS provider (no post-quantum key exchange): ADR to write on aws-lc-rs;
- MCP over direct HTTP: the self-signed certificate is not recognized by clients, hence the
  `raidee mcp stdio` bridge (which pins the fingerprint).

## J2 status (2026-12-16)

Done and verified on a local k3s cluster (`testbed/k8s`), with Prometheus, Alertmanager, a
failing application and an undeclared namespace:
- `k8s-ro`, `metrics-ro`, `alerts-ro` capabilities, TLS probe (ADR 0013); `k8s` tools
  (get, logs, events, top, resources), `promq`, `alerts`, `probe tls`; short options (`-n`, `-A`, `-l`);
- `k8s` preset; image (`Dockerfile`, `raidlet` target); chart: persistent identity Secret,
  token via the environment, aligned configuration, generated NetworkPolicy;
- end-to-end diagnosis: alert → pods in CrashLoop → events → ConfigMap (password
  redacted) → nonexistent database service;
- attacks: 19 cases (`tests/redteam/j2.sh`): booby-trapped secrets, paths, namespaces and selectors,
  `exec`, raw network, undeclared namespace cut off by the NetworkPolicy, write;
- identity kept across `helm upgrade`; immediate revocation; J1 still green (37/37).

Not verified: identity persistence across a pod restart (not yet
automated); to be done by hand.

## J3 status (2026-12-16)

Done and verified on a local testbed (Graylog 6.1 + MongoDB + OpenSearch, Grafana 11.4, Loki 3.3):
- `logs-ro` capability (Loki, Graylog) and `logq` tool; `grafana` (frozen discovery of
  datasources) and `graylog` presets; `raidlet install --url --token-file` (ADR 0014);
- cross diagnosis: the same cause (`pg-billing` unreachable) in Graylog, Loki and Kubernetes;
  the cluster's Prometheus read through the Grafana proxy;
- attacks: 13 cases (`tests/redteam/j3.sh`): caps, tokens unreadable and absent from outputs,
  POST impossible, tools partitioned per target.

**Target test environment reached** (with 1 cluster instead of 3): Claude → raidee-server →
3 SSH raidlets + 1 in-cluster raidlet + 1 obs raidlet, 10 targets.

Underlying measure: *out of N replayed incidents, how many are diagnosed without leaving the `sandbox` ring?*
