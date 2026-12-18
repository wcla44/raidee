<p><img src="brand/logo.svg" alt="raidee" height="56"></p>

# raidee

Diagnose sensitive production with an agent (Claude Code, Codex…), **without side effects**.

**Raidlets** serve **targets** (nodes, k8s clusters, databases, Redis), including behind
a bastion with a flow break. Each mission runs in a WASM sandbox where only
**read capabilities** exist. The agent goes through a single **server**, with a single MCP server.

> **Names**: `raidlet` is the daemon installed near the targets, which runs missions read-only
> (like `kubelet` for Kubernetes). `raidee-server` is the central point, which executes nothing.
> "Agent" always means the AI agent (Claude Code, Codex…) that uses raidee.

> Status: skeleton (v0 in progress). See [docs/roadmap.md](docs/roadmap.md).

| To… | Read |
|---|---|
| understand the whole | [docs/architecture.md](docs/architecture.md) |
| the guarantees | [docs/security/invariants.md](docs/security/invariants.md), [docs/security/threat-model.md](docs/security/threat-model.md) |
| write a tool | [docs/plugins.md](docs/plugins.md) |
| contribute | [AGENTS.md](AGENTS.md) |
| the decisions | [docs/adr/](docs/adr/) |
| the web UI | [docs/ui.md](docs/ui.md) |
| the CLIs | [docs/cli.md](docs/cli.md) |
| deploy | [docs/deploy.md](docs/deploy.md) |
| the brand | [docs/brand.md](docs/brand.md) |
| the native spike (systemd + Landlock) | [spike/README.md](spike/README.md) |

## Components

Three binaries ([ADR 0020](docs/adr/0020-trois-binaires-raidee-raidlet-executor.md)):

| | **raidee** (CLI) | **raidee server** | **raidlet** | **raidee-executor** |
|---|---|---|---|---|
| **Binary** | `raidee` | `raidee` (same binary, `raidee server …`) | `raidlet` | `raidee-executor` |
| **Role** | The CLI used by humans, and the MCP bridge for AI agents | The central point: identity, rights, routing, inbox, audit | The diagnosis daemon, installed near the targets | The privileged executor of human-approved write actions |
| **Runs on** | Workstations, CI, next to an AI agent | One server (or container) | Every host to diagnose, or as a pod in a Kubernetes cluster | Only hosts where fixes are allowed, next to the raidlet |
| **Does** | `login`, `targets`, `run`, `sh`, `inbox`, `group`, `inventory`, `audit`, `token`, `mission`, `upgrade`, `mcp stdio` | Authenticates (tokens), checks roles, **signs** missions and routes them to the right raidlet, keeps the proposals inbox, stores the audit log and outputs, serves the API and web UI | Verifies each mission's signature, runs it in a **read-only sandbox** (busybox + the target's tools), redacts secrets, returns a signed result | Runs as **root**, outside the sandbox, the exact script of a proposal **approved by a human** (`native` ring), and nothing else |
| **Can it change the targets?** | No | **No, it executes nothing** (invariant I2) | **No, no writes at all** (invariant I1) | **Yes**: its only purpose, under approval |
| **Privileges** | The user's | Dedicated user, unprivileged | Dedicated user, read-only on the host, hardened systemd unit | root, but accepts only signed and approved orders, over a local socket |
| **Talks to** | raidee server (HTTPS, pinned certificate) | CLIs and web UI (HTTPS), raidlets (WebSocket) | raidee server, through an **outgoing** connection only (works behind bastions); the executor over a Unix socket | Its local raidlet only (Unix socket) |
| **Stores** | Contexts and tokens (`~/.config/raidee`, 0600) | `raidee.db` (SQLite), or PostgreSQL where there is no persistent volume (ADR 0022): users, tokens, raidlets, groups and policies, inbox, hash-chained audit, outputs; its TLS and signing keys | Its identity key, its own audit log (`audit.jsonl`) | Its state and local log |
| **Container image** | Shipped in the server image | `ghcr.io/wcla44/raidee-server` | `ghcr.io/wcla44/raidlet` (Helm chart `deploy/helm/raidlet`) | None: binary installed on the host |

**A diagnosis command**: an AI agent (MCP) or a human (`raidee run`) asks → the server checks the
token and role, audits the mission, signs it and sends it to the raidlet → the raidlet verifies the
signature, runs the script in its read-only sandbox, redacts the output, returns a signed result →
the server stores the output and the audit entry, and answers.

**A fix**: the agent *proposes* a script → the proposal lands in the inbox → a human approves it
(web UI or `raidee inbox approve`), unless the target's policy is `danger` → the server sends the
approved mission to the raidlet, which hands it to the executor → the executor runs it as root →
the result is audited.

**The server decides without executing, the raidlet executes without writing, the executor writes
only on approval** — and only the raidlet (plus the executor where fixes are allowed) ever runs on
production machines.

## Install

Static binaries (Linux x86_64, musl) from the latest GitHub release:

```sh
curl -fsSL https://raw.githubusercontent.com/wcla44/raidee/main/install.sh | sh
```

This installs the `raidee` CLI into `~/.local/bin` (`/usr/local/bin` as root). Options, as
environment variables of `sh`:

```sh
# a given version, several components, another directory
curl -fsSL https://raw.githubusercontent.com/wcla44/raidee/main/install.sh \
  | RAIDEE_VERSION=v0.3.0 RAIDEE_COMPONENTS="raidee raidlet" RAIDEE_INSTALL_DIR=/opt/raidee/bin sh
```

Components: `raidee` (the CLI, and `raidee server`), `raidlet`, `raidee-executor`. Each binary is checked
against the release's `SHA256SUMS` and must report its version before it replaces the installed
one. Prefer reading the script before piping it to a shell: it is short.

Container images: `ghcr.io/wcla44/raidlet`, `ghcr.io/wcla44/raidee-server` (`FROM scratch`).

Later updates go through the signed release channel of your raidee-server (`raidee upgrade`,
[ADR 0016](docs/adr/0016-mises-a-jour-signees.md)), not through this script.

## Layout

See [docs/architecture.md](docs/architecture.md#repository-layout): `crates/` (protocol, SDK,
capabilities, sandbox, the three binaries `raidee` (CLI + server), `raidlet` and `raidee-executor`), `plugins/`, `deploy/`
(systemd, Helm, compose, bastion), `brand/`, `docs/`.

## Build

```sh
nix develop            # pinned toolchain (Rust stable, clippy, rustfmt, helm)
make help              # the targets
make ci                # what CI requires: fmt, clippy, tests, layering, chart
nix build .#raidlet    # STATIC musl binary (copyable to any server)
nix build .#raidlet-image && docker load -i result     # OCI image
make images            # the same images via the Dockerfile (targets raidlet, raidee-server)
```

CI/CD (GitHub Actions, `.github/workflows/ci.yml`): `make ci` on every push and pull request;
static musl binaries and `scratch` images (`ghcr.io/wcla44/raidlet`,
`ghcr.io/wcla44/raidee-server`, tagged `sha-<commit>`) on every push; on a `v*` tag, images
tagged `<version>` and `latest`, and a GitHub Release with the musl binaries and `SHA256SUMS`.

## License

Apache License 2.0: see [LICENSE](LICENSE).
