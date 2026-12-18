# Configuring a raidlet

One TOML file per raidlet. **Restrictive by default**: a capability that is absent does not exist,
and a policy that is absent denies. Full example: `examples/raidlet.toml`.

```toml
[raidlet]
id = "zone-x"
server_key = "ed25519:…"          # the server's public key, pinned
max_mission_ttl = "120s"

[target.node-a]
kind = "node"
caps = ["vfs", "journal", "net-probe"]
vfs = { trees = ["/etc", "/var/log", "/proc", "/sys/class/net"], mask = ["/etc/shadow", "/etc/ssl/private", "*.key", "*.pem"] }
net-probe = { allow = ["10.0.0.0/8:*", "dns"] }
rings = ["sandbox"]                # "native" must be added explicitly

[target.pg-billing]
kind = "postgres"
caps = ["sql-ro"]
sql-ro = { dsn = "host=pg-billing.example.internal dbname=billing user=raidlet_ro", password_file = "/etc/raidlet/creds/pg-billing.pw", statement_timeout = "5s", max_rows = 10000 }
```

### PostgreSQL (`sql-ro`, ADR 0023)

```toml
[target.pg-billing]
kind = "postgres"
caps = ["sql-ro"]
# exactly ONE source of address and account:
sql-ro = { dsn = "host=pg-billing.example.internal port=5432 dbname=billing user=raidlet_ro", password_file = "/etc/raidlet/creds/pg-billing.pw" }
# sql-ro = { dsn = "…", password_env = "PG_BILLING_PASSWORD" }
# sql-ro = { dsn_file = "/etc/raidlet/creds/pg-billing.dsn" }      # full DSN, password included
# sql-ro = { dsn_env = "PG_BILLING_DSN" }
# sql-ro = { credentials_file = "/etc/raidlet/creds/pg-billing.json" }
```

| Field | Default | Meaning |
|---|---|---|
| `dsn` | — | libpq-style DSN (`host=… port=… dbname=… user=…`) or URL (`postgresql://user@host/db`), **without password**: a DSN with a password is refused at load time |
| `password_file` / `password_env` | — | with `dsn`: the password, by reference |
| `dsn_file` / `dsn_env` | — | a full DSN, password included, by reference |
| `credentials_file` | — | a JSON credentials file (managed-database shape, below) |
| `tls` | `verify-full` | `verify-full`: TLS required, certificate chain and host name verified; `disable`: no TLS (Unix socket, local listener), to be chosen explicitly |
| `ca_file` | system bundle | CA of the server certificate (PEM); otherwise `SSL_CERT_FILE` or the distribution bundle |
| `statement_timeout` | `5s` | per statement, capped at `60s`; `lock_timeout` is the smaller of this and `1s` |
| `max_rows` | `1000` | rows returned at most, capped at `100000` (the `sql` tool asks for 200 unless `--max-rows`) |
| `max_bytes` | `4194304` | bytes of values returned at most, capped at 16 MiB |
| `connect_timeout` | `5s` | connection timeout |

Secrets are read at each connection (a rotated Kubernetes Secret is picked up without restart)
and never appear in an output or an error. Options set in the DSN (`sslmode`, `options`…) are
overridden by the target's settings.

The credentials file (managed-database shape; `type`, if present, must be `postgresql`; the TLS mode
comes from the target's `tls`, not from `ssl`; the hosts are the `writers`, tried in order):

```json
{"type": "postgresql", "user": "raidlet_ro", "password": "…", "database": "billing", "ssl": true,
 "writers": ["pg-billing-1.example.internal:5432", "pg-billing-2.example.internal:5432"]}
```

**The role.** The raidlet checks the role at every connection and **refuses to serve the target**
(reported degraded, with the list of offending rights) if it is superuser, has
`CREATEROLE`/`CREATEDB`/`REPLICATION`/`BYPASSRLS`, is a member of a dangerous predefined role
(`pg_signal_backend`, `pg_write_all_data`, `pg_*_server_files`, `pg_execute_server_program`…) or
of another login role, holds any write privilege (table, column, sequence `UPDATE`) outside the
catalogs, can execute a function with a non-transactional effect (`pg_reload_conf`, `lo_export`,
`pg_read_file`…), a `SECURITY DEFINER` function or dblink, or can use a foreign server. A role
that passes:

```sql
CREATE ROLE raidlet_ro LOGIN PASSWORD '…' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE raidlet_ro SET default_transaction_read_only = on;   -- defense in depth
ALTER ROLE raidlet_ro SET statement_timeout = '30s';
GRANT CONNECT ON DATABASE billing TO raidlet_ro;
GRANT pg_monitor TO raidlet_ro;          -- pg_stat_activity of all sessions, pg_settings, sizes
-- optional, to read application data (sql query) — read only:
GRANT USAGE ON SCHEMA public TO raidlet_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO raidlet_ro;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO raidlet_ro;
```

Grant nothing else: in particular no `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE` (even on a single
column), no sequence `UPDATE`, no `EXECUTE` on `SECURITY DEFINER` helpers, no membership in an
application role. `pg_read_all_data` is acceptable (read only); `pg_monitor` is enough for the
diagnostic tools. What remains possible, by nature, is listed in ADR 0023 (advisory locks until
disconnection, cancelling the raidlet's own sessions).

### Observability

```toml
[target.prom-eu]
kind = "prometheus"
caps = ["metrics-ro"]
metrics-ro = { url = "https://prometheus.example.internal", token_file = "/etc/raidlet/creds/prom-viewer.token", max_range = "7d", min_step = "15s", max_series = 5000, timeout = "20s" }

[target.loki-eu]
kind = "loki"
caps = ["logs-ro"]
logs-ro = { backend = "loki", url = "https://loki.example.internal", token_file = "/etc/raidlet/creds/loki-viewer.token", max_range = "24h", max_lines = 5000, timeout = "30s" }

[target.am-eu]
kind = "alertmanager"
caps = ["alerts-ro"]
alerts-ro = { backend = "alertmanager", url = "https://alertmanager.example.internal" }
```

#### Grafana Mimir (and other multi-tenant backends)

Mimir serves the Prometheus API under a prefix (`/prometheus`) and its Alertmanager under
`/alertmanager`; both require the tenant header `X-Scope-OrgID`, usually with basic
authentication (user = tenant, password = token) at the gateway, or a bearer token. Multi-tenant
Loki takes the same header.

```toml
[target.mimir-team-a]
kind = "prometheus"
caps = ["metrics-ro"]
metrics-ro = { url = "https://mimir.example.internal/prometheus", tenant = "team-a", auth = "basic", token_file = "/etc/raidlet/creds/mimir.token" }

[target.mimir-team-a-alerts]
kind = "alertmanager"
caps = ["alerts-ro"]
alerts-ro = { url = "https://mimir.example.internal/alertmanager", tenant = "team-a", auth = "bearer", token_env = "MIMIR_TOKEN" }
```

| Field | Applies to | Meaning |
|---|---|---|
| `tenant` | `metrics-ro`, `alerts-ro`, `logs-ro` (Loki) | sent as `X-Scope-OrgID`; 1 to 150 characters among `A-Z a-z 0-9 ! - _ . * ' ( )`, plus `\|` for federated queries; anything else (CR/LF included) is refused at load time |
| `auth` | same | `bearer` or `basic`; absent: bearer token from `token_file` if set (previous behavior) |
| `user` | `auth = "basic"` | basic user; defaults to `tenant` |
| `token_file` / `token_env` | same | the token (bearer) or the password (basic), by reference; at most one of the two |

The secret is read at each request and removed (raw and base64-encoded) from any error, even if
the backend echoes it back. `logs-ro` with `backend = "graylog"` takes `token_file` only.

### Out-of-tree plugins

Tools written in other repositories, built as WASM modules (ADR 0024, see
[plugins.md](plugins.md#writing-an-out-of-tree-plugin)). Declared once, pinned by their SHA-256,
then enabled per target:

```toml
[plugin.acme]
path = "/opt/raidee/plugins/acme.wasm"   # absolute path
sha256 = "3f1c…"                         # 64 lowercase hex characters

[target.node-a]
kind = "node"
caps = ["vfs", "net-probe"]
plugins = ["acme"]                       # tools of `acme` appear here if their caps are granted
```

Fail-closed: a missing module, a hash that differs, a module refused by the host (import other
than the host's, invalid manifest, tool name that shadows a built-in tool or a sandbox program)
or a target that lists an undeclared plugin makes the raidlet refuse to start;
`raidlet config validate` loads the plugins and reports the same errors.

On the server side, alert intake and topology (v4):

```toml
[alerts.alertmanager-eu]
secret = "vault:obs/am-webhook"            # authenticates the incoming webhook
dedup = "fingerprint"
max_prediag_per_minute = 10
route = [
  { match = 'instance=~"(.+):9100"', target = "node-$1" },
  { match = 'cluster="prod-1"',      target = "k8s-prod-1" },
  { match = 'job="postgres-billing"', target = "pg-billing" },
]
```

Credentials are always **references**, never values (I3): a file (`*_file`, typically a mounted
Kubernetes Secret or a `0600` file) or an environment variable (`*_env`). `vault:` references are
not implemented yet.

## Server storage

`server.toml` takes an optional `[storage]` section ([ADR 0022](adr/0022-stockage-postgresql.md)).
Absent: SQLite in `<data_dir>/raidee.db`, as always.

| Key | Values | Default |
|---|---|---|
| `backend` | `sqlite`, `postgres` | `sqlite` |
| `dsn_file` | file holding a libpq DSN (`postgresql://…` or `host=… user=…`) | — |
| `dsn_env` | environment variable holding the DSN | — |
| `credentials_file` | JSON `{"type": "postgresql", "user", "password", "database", "ssl", "writers": ["host:port", …]}`; other keys ignored | — |
| `tls` | `verify-full` (TLS required, chain and host name verified), `disable` (clear text) | `verify-full`; with `credentials_file` and `"ssl": false`, startup is refused unless `disable` is written |
| `ca_file` | PEM file of the CA(s) to trust | the system roots |
| `connect_timeout_s` | seconds | `10` |

Exactly one of `dsn_file`, `dsn_env`, `credentials_file`. A DSN or password written in the file
(`dsn`, `url`, `password` keys) is refused, as is any unknown key, and PostgreSQL options given
without `backend = "postgres"`: a typo must not silently fall back to SQLite. The `sslmode` of a
DSN is ignored (TLS policy comes from `tls`); a Unix-socket host is local and never uses TLS.

### Encryption and replication of the SQLite database (ADR 0026)

```toml
[server]
data_dir = "/var/lib/raidee"            # may be an emptyDir
secrets_dir = "/etc/raidee/secrets"     # tls.crt, tls.key, signing.key (default: data_dir)

[storage]
backend = "sqlite"

[storage.encryption]
cipher = "aegis"                        # aegis (default) | chacha20 | sqlcipher
key_id = "k1"                           # recorded next to the database; another one is refused
key_file = "/etc/raidee/db/master.key"  # 64 hex digits (or key_env = "RAIDEE_DB_KEY")

[storage.replica]
endpoint = "https://s3.example.net"
region = "eu-west-1"
bucket = "raidee"
prefix = "prod/server"                  # one server per prefix
access_key_file = "/etc/raidee/s3/access_key"   # or access_key_env
secret_key_file = "/etc/raidee/s3/secret_key"   # or secret_key_env
# path_style = true                     # default; false for virtual-host addressing
# ca_file = "/etc/raidee/s3-ca.pem"     # default: the system roots
# interval_ms = 1000                    # shipping period = maximum loss on a hard kill
# generation_size_mib = 64              # new generation beyond this much shipped WAL
# generations_retained = 3              # older generations kept besides the current one
# shutdown_flush_timeout_s = 30
```

| Key | Values | Default |
|---|---|---|
| `encryption.cipher` | `aegis`, `chacha20`, `sqlcipher` | `aegis` |
| `encryption.key_id` | name of the master key, `a-z A-Z 0-9 - _ .` | — |
| `encryption.key_file` / `key_env` | 256-bit master key, 64 hex digits | exactly one |
| `replica.endpoint` | `https://…` (`http://` only with `insecure_http = true`) | — |
| `replica.region`, `bucket`, `prefix` | SigV4 region, bucket, object prefix | — |
| `replica.access_key_file` / `access_key_env` | access key id | exactly one |
| `replica.secret_key_file` / `secret_key_env` | secret key | exactly one |
| `replica.interval_ms` | 100 – 60000 | `1000` |
| `replica.generation_size_mib` | 1 – 4096 | `64` |
| `replica.generations_retained` | 0 – 1000 | `3` |

`[storage.replica]` requires `[storage.encryption]`. Keys written in the file (`key`,
`access_key`, `secret_key`) and unknown keys are refused. Both sections are refused with
`backend = "postgres"`.

