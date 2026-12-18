# The CLIs

Three binaries, one style. They share `raidee-cli-kit`: global options, colors, output formats,
exit codes, completion. Why three and not one? The binary installed in production (`raidlet`)
must contain **only** what runs there: no server code, no client
([ADR 0010](adr/0010-trois-binaires-une-api.md), binaries regrouped by [ADR 0020](adr/0020-trois-binaires-raidee-raidlet-executor.md)).

| Binary | For whom | Where it runs | Who it talks to |
|---|---|---|---|
| `raidee` | humans, scripts, CI | workstation, CI | **only** raidee-server (HTTPS `/api/v1`) |
| `raidee server …` (same binary) | the operator of the central server | the server | raidlets (incoming connections), the local daemon (admin Unix socket) |
| `raidlet` | the operator of a zone | near the targets | raidee-server (outgoing connection) or stdio (bastion); its local daemon (Unix socket) |
| `raidee-executor` | the operator of a zone where fixes are allowed | near the targets, as root | its local raidlet only (Unix socket) |

## Communication

```
 raidee (CLI) ───── HTTPS /api/v1  (user token) ─────────┐
 AI agent (Claude) ─ HTTPS /mcp   (user token) ──────────┤──► raidee-server ◄── outgoing TLS ── raidlet
 alerting ───────── HTTPS /hooks/<source> (secret) ──────┘         ▲                             ▲
                                                                    │ unix /run/raidee-server/     │ unix /run/raidlet/
                                                    raidee server admin … (root, raidee group)     raidlet status|doctor
```

- **One API, several facades.** `/api/v1` (REST JSON, streams over SSE) and `/mcp` call the
  **same** server functions: same rights, same policy, same audit. The CLI can do everything an AI
  agent can, and vice versa. The OpenAPI spec is generated from the code.
- **The CLI never talks to a raidlet.** Everything goes through the server, which gives a single
  point of audit and policy.
- **Local administration over a Unix socket** (`raidee server admin …`, `raidlet status`). No
  network admin port. Access rights are those of the socket file: root or the dedicated group.
- **Authentication.** v0: user token (`raidee server admin user-add`, then `raidee login`).
  v1: OIDC SSO with *device flow* (`raidee login` opens the browser). Tokens are stored in the
  system keyring, or failing that in `~/.config/raidee/credentials.toml` (0600).
- **Contexts** like kubectl: one per server (`raidee context ls|use`), with the server fingerprint
  pinned at the first `login`, or, for a server behind a TLS-terminating proxy, the certificate
  authority to trust (`--ca system|<file.pem>`, ADR 0025). `https://` only.

## `raidee`

```
raidee login <url> [--token-file F] (--fingerprint sha256:… | --ca system|<ca.pem>) [--name N]
raidee logout | context ls|use|rm | status | doctor

raidee targets [--kind K] [--raidlet R] [-l env=prod]      # visible targets
raidee describe <target>                                    # capabilities, tools, policy, health
raidee tools <target> [tool]                                # tools, or a tool's help
raidee run <target> [--timeout 30s] [--ring sandbox|native] [--reason "…"] -- '<script>'
raidee sh <target>                                          # interactive shell: one line = one mission
raidee snapshot <target> [--diff 24h]
raidee alerts [-l severity=critical]
raidee findings [--since 2h] [-f]

raidee approvals ls | approve <id|code> | deny <id> [--reason]
raidee audit [--target T] [--user U] [--since 24h] [--verify]
raidee policy show | check <user> <target> [--ring native]

raidee join-token create <name> [--ttl 1h] [--auto-approve] [--group G] | ls | revoke <name>
raidee raidlet ls | approve <name> | revoke <name> | group <name> <group>
raidee group ls | create <g> [--description D] [--apply off|human|danger] | set <g> [--description D] [--apply …|inherit] | rm <g>
raidee inventory export | diff -f <file> [--prune] | apply -f <file> [--prune]
raidee user add <name> [--role viewer|operator|approver|admin] | ls | rm | token <name>
raidee token ls | create [--label L] | rotate | revoke <tk-id>   # your own access tokens
raidee mission <id>                                         # stored output of a mission (admin or author)

raidee mcp install claude|codex|generic [--apply]           # prints or runs `claude mcp add …`
raidee mcp stdio                                            # MCP bridge stdio ↔ HTTPS
raidee completion bash|zsh|fish|elvish|powershell
```

`raidee token` manages **your own** access tokens, whatever your role (ADR 0018): one per machine
or use (laptop, CI, an agent's MCP bridge), up to 16. `create` prints the new token once;
`rotate` replaces the token of the current context and saves the new one in it (with
`RAIDEE_TOKEN` set, it prints it instead); `revoke` takes an id from `ls` (`*` marks the token of
the current context). Token values never appear in listings or in the audit log.

`raidee run` is **the same thing** as the MCP tool `run`: a human can replay exactly what an AI
agent did by copying the line from the audit log.

## `raidee server`

The central server is a subcommand of the `raidee` binary; its service, directories and image keep
the name `raidee-server`.

```
raidee server init --url https://raidee.example.internal:8443 [--listen 0.0.0.0:8443]
                  [--data-dir /var/lib/raidee-server] [--tls self-signed|files] [--dry-run]
raidee server serve
raidee server admin user-add <name> [--role admin] | join-token <name> [--ttl 1h] [--group G] | audit-verify
raidee server admin user-token <name> [--label L] [--replace] | user-tokens <name>
raidee server db status | migrate          # PostgreSQL storage (ADR 0022)
raidee server config validate | show | schema
raidee server gen systemd | compose | helm-values
raidee server rotate-keys | backup <file>
raidee server completion <shell>
```

`init` writes a **commented** configuration, the keys, the self-signed certificate (its
fingerprint is printed for `raidee login`), the systemd unit, and the first admin's token. It ends
with the next steps to copy.

`db status` compares the database schema with the migrations embedded in the binary (exit code 1
if they differ: the server would refuse to start). `db migrate` applies the missing migrations of
`deploy/postgres/`, recorded in `gorp_migrations` exactly as sql-migrate does: for development,
tests and the testbed; in production the database platform applies them and the server runs no
DDL. With SQLite (the default) both are no-ops: the schema is created and migrated when the file
is opened.

`admin user-token` issues an **additional** token for a user who lost theirs; `--replace` also
revokes all their other tokens (compromised account). Both run on the server host, against the
database, without a token.

## `raidlet`

```
raidlet install --preset P [--preset P2…] --join <token> [--url U…] [--token-file F…] [--name N] [--dry-run]
raidlet join <token> | serve | stdio
raidlet init --preset P…                                  # commented configuration, without installing
raidlet config validate | show | schema
raidlet preset ls | show <preset>
raidlet discover                                          # suggests targets (cluster: Prometheus services,
                                                           #  Alertmanager, Loki; node: journal, sockets)
raidlet gen systemd | k8s [-f values.yaml] [--join J] | helm-values | authorized-keys <pubkey>
raidlet selftest                                          # do the protections really hold?
raidlet doctor                                            # server reachable? credentials resolved? targets reachable?
raidlet status | uninstall
raidlet completion <shell>
```

Presets: `node`, `k8s`, `prometheus`, `alertmanager`, `loki`, `grafana`, `graylog`,
`opensearch`, `postgres`, `redis`. A preset is **the minimum**: read capabilities, secret masks,
limits. `raidlet preset show <p>` prints exactly what it grants.

## Global options (all three CLIs)

| Option | Env | Effect |
|---|---|---|
| `-o, --output auto\|table\|json\|jsonl\|yaml` | `RAIDEE_OUTPUT` | `auto` = `table` in a terminal, `json` otherwise |
| `--color auto\|always\|never` | `RAIDEE_COLOR`, `NO_COLOR`, `CLICOLOR_FORCE` | no color outside a terminal or with `NO_COLOR` |
| `-v, -vv` | | details on stderr |
| `-q, --quiet` | | data only |
| `--context` (raidee) | `RAIDEE_CONTEXT` | server to use |
| `-c, --config` (server, raidlet) | `RAIDEE_SERVER_CONFIG`, `RAIDLET_CONFIG` | configuration file |

Precedence: **option > environment variable > file > default**.

## Output

- **stdout = data, stderr = everything else** (progress, warnings, hints):
  `raidee targets -o json | jq` always works.
- Aligned tables in a terminal, without borders. Names (targets, raidlets) are in the brand
  color, metadata in gray.
- Every error says **what to do next**, with the command to copy:

  ```
  ✗ raidlet « srv2 » injoignable depuis 4 min
    → vérifier sur la machine : raidlet doctor
  ```
- Exit codes are stable, so scripts and AI agents can rely on them:

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | error |
| 2 | incorrect usage |
| 3 | denied by policy |
| 4 | awaiting human approval |
| 5 | target or raidlet unreachable |
| 6 | the mission script failed (its code is in the output) |
| 124 | timeout |
| 125 | rejected by the raidlet (invalid mission, degraded protections) |

## Colors and symbols

| Role | Color | Symbol (ASCII fallback) |
|---|---|---|
| brand: names, titles | `#4C6FFF`, bold (bright blue ANSI without truecolor) | — |
| success, healthy | green | `✓` (`ok`) |
| warning, degraded | yellow | `!` (`!!`) |
| awaiting approval | yellow | `◷` (`..`) |
| error, denial | red, bold | `✗` (`xx`) |
| metadata | gray (dim) | — |
| command to copy | cyan | `→` |

Color **never** carries information on its own: there is always a symbol or a word. The ASCII
fallback is enabled with `RAIDEE_ASCII=1` or by a terminal without UTF-8.

## Autocompletion

- **Static** (commands, options, closed sets of values such as presets, formats and rings):
  generated by clap, already working.

  ```sh
  raidee completion zsh > "${fpath[1]}/_raidee"
  raidee completion fish > ~/.config/fish/completions/raidee.fish
  raidee completion bash > /etc/bash_completion.d/raidee
  ```
- **Dynamic** (names of targets, raidlets, tools, users, approval IDs): the shell calls the binary
  back (`COMPLETE=zsh raidee …`, dynamic `clap_complete`), which queries the server. Responses are
  **cached for 60 s** in `~/.cache/raidee/`, so that completion stays instant and works offline with
  the last known values. `raidee run <TAB>` suggests targets, `raidee tools node-a <TAB>` the
  target's tools.

## Configuration files and templates

| File | Where | Generated by |
|---|---|---|
| client | `~/.config/raidee/config.toml` (contexts), `credentials.toml` (0600) or keyring | `raidee login` |
| server | `/etc/raidee-server/server.toml`, data in `/var/lib/raidee-server` (or PostgreSQL, `[storage]`) | `raidee server init` |
| raidlet | `/etc/raidlet/raidlet.toml`, state (key, audit, nonces) in `/var/lib/raidlet` | `raidlet install` / `init` |
| raidlet k8s | ConfigMap + Secret, via the chart | `helm install` / `raidlet gen k8s` |

- **TOML everywhere**, generated **with comments**: each key says what it does and its default
  value.
- **JSON Schema** produced from the Rust types (`… config schema`). Generated files start with
  `#:schema …`, which gives completion and validation in the editor (taplo, Even Better TOML).
- **Deployment templates** (`deploy/`): single sources, **embedded in the binaries** so that `gen`
  and `install` work offline with a single binary. They are tested in CI (`helm lint`,
  `helm template`, `systemd-analyze verify`).

## Inbox and apply policies (ADR 0015)

```sh
raidee inbox ls [--all | --status done]        # proposals (default: pending)
raidee inbox show <id>                          # reason, risk, rollback, exact script, result
raidee inbox approve <id> [--note …] [--yes]    # review + "yes"; waits for and prints the result
raidee inbox reject <id> --note "reason"        # the reason is sent back to the agent
raidee inbox wait <id>                          # wait for a proposal to finish
raidee inbox propose <target> --reason … [--risk …] [--rollback …] -- <script>

raidee raidlet group <raidlet> <group>          # put a raidlet into an environment (see below)
raidee policy ls                                # explicit policies and effective policy
raidee policy set group:prod off                # off | human (default) | danger | inherit
raidee policy set raidlet:bac-a-sable danger    # the raidlet overrides its group
```

## Groups and inventory as code (ADR 0021)

A **group** is an environment (prod, staging, dev…) carrying an apply policy for writes, which a
raidlet can override. `default` always exists: it is the pool of raidlets nobody placed.

```sh
raidee group ls                                  # groups, effective policy, members (* = declared, not enrolled yet)
raidee group create prod --description "Production" --apply human
raidee group set dev --apply danger              # off | human | danger | inherit
raidee group rm staging                          # empty groups only, never default
raidee raidlet group web1 prod                   # works before web1 enrolls
raidee join-token create web2 --group prod       # web2 lands in prod when it joins
```

Where a raidlet lands when it enrolls: the group of its join token, else its declared placement,
else `default`. If the token and the placement disagree, enrollment is refused (nothing consumed).

The same state can be described in a file and versioned:

```toml
# inventory.toml
[groups.prod]
description = "Production"
apply = "human"            # off | human | danger; absent: human (default)

[groups.lab]
apply = "danger"           # agents apply their own proposals: disposable environments only

[raidlets.web1]
group = "prod"             # absent: default

[raidlets.db1]
group = "prod"
apply = "off"              # override for this raidlet; absent: inherit the group
```

```sh
raidee inventory export > inventory.toml         # start from the current state
raidee inventory diff -f inventory.toml          # the plan; exit code 10 when something would change
raidee inventory apply -f inventory.toml         # all or nothing, audited
raidee inventory apply -f inventory.toml --prune # the file describes everything: remove the rest
```

Without `--prune`, what the file does not mention is left alone. With `--prune`, undeclared
groups (except `default`) are deleted and undeclared raidlets go back to `default` without
override. Unknown fields and modes are refused, so a typo never means "inherit". In CI, run
`diff` to detect drift and `apply` with a dedicated admin token.

`raidee approvals` is an alias of `raidee inbox`. On the agent side, MCP exposes `propose` and
`proposal` (waiting for the result). The `apply` field of `targets` tells it what to expect.

## Updates (ADR 0016)

```sh
# once, on the machine that builds releases (key kept OUT of production)
raidee release keygen --out ~/.config/raidee/release.key        # prints the public key
raidee login https://raidee:8443 --fingerprint … --token-file … --release-key <public key>

# for each version
raidee release build --key ~/.config/raidee/release.key --version 0.3.0 --out dist/0.3.0 \
  raidlet=… raidee-executor=… raidee=…
raidee release publish dist/0.3.0          # admin; rejected if unsigned, incomplete or older

raidee upgrade --check                     # whole fleet: installed, available, command (exit code 10 if behind)
raidee upgrade                             # this CLI
sudo raidee server upgrade [--check]       # the server, from the release it publishes
sudo raidlet upgrade [--check]            # a raidlet (and raidee-executor if installed)
```

In-cluster raidlets are updated through Helm (`--set image.tag=<version>`).
