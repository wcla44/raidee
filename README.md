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

Components: `raidee` (CLI), `raidlet`, `raidee-server`, `raidee-native`. Each binary is checked
against the release's `SHA256SUMS` and must report its version before it replaces the installed
one. Prefer reading the script before piping it to a shell: it is short.

Container images: `ghcr.io/wcla44/raidlet`, `ghcr.io/wcla44/raidee-server` (`FROM scratch`).

Later updates go through the signed release channel of your raidee-server (`raidee upgrade`,
[ADR 0016](docs/adr/0016-mises-a-jour-signees.md)), not through this script.

## Layout

See [docs/architecture.md](docs/architecture.md#repository-layout): `crates/` (protocol, SDK,
capabilities, sandbox, the three binaries `raidee`, `raidee-server` and `raidlet`), `plugins/`, `deploy/`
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
