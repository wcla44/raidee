# Deploying raidee

Goal: **safe, and yet about ten commands** for a complete environment, without writing
a single configuration file by hand.

## The reference environment

```
 workstation: Claude Code ──MCP (HTTPS + token)──► raidee-server
                                                ▲   ▲   ▲      OUTBOUND connections only,
             ┌──────────────────────────────────┘   │   └───────────────────┐   no port open on the prod side
             │ TLS, pinned keys                     │                       │
  3 × in-cluster raidlet (pod)        3 × raidlet on SSH server     1 × "obs" raidlet
  k8s API (view) + internal            hardened systemd service         Grafana (Viewer) + Graylog (read)
  monitoring + databases + network probes
```

## Step by step

```sh
# 1. The server
raidee server init --url https://raidee.example.internal:8443
#   → keys, self-signed certificate (fingerprint displayed), commented server.toml, systemd unit,
#     first admin's token, next steps
systemctl enable --now raidee-server

# 2. The workstation
raidee login https://raidee.example.internal:8443 --fingerprint sha256:… --token-file admin.token
raidee mcp install claude --apply          # = claude mcp add --transport http raidee …/mcp --header …

# 3. One enrollment token per raidlet (single use, 1 h)
raidee join-token create prod-1            # → raidee-join-eyJ… (URL + server fingerprint + secret)

# 4a. Each cluster
helm install raidlet raidee/raidlet -n raidee --create-namespace \
  --set cluster=prod-1 --set join=raidee-join-eyJ… -f values-prod-1.yaml
#   (without Helm: raidlet gen k8s -f values-prod-1.yaml --join … | kubectl apply -f -)

# 4b. Each SSH server
scp raidlet srv1: && ssh srv1 sudo ./raidlet install --preset node --join raidee-join-eyJ…

# 4c. Observability
raidlet install --preset grafana --url https://grafana… --token-file grafana-viewer.token \
                 --preset graylog --url https://graylog… --token-file graylog-ro.token \
                 --join raidee-join-eyJ…

# 5. Verify
raidee raidlet ls        # 7 raidlets, version, health, self-test
raidee targets
```

## Enrollment: how trust is established

1. `raidee join-token create` produces a token that contains the server's **URL**, the **fingerprint**
   of its key and a **single-use secret** that expires (1 h by default).
2. The raidlet generates its Ed25519 key pair **on the spot**. Its private key never leaves the
   machine (the pod, in k8s).
3. It connects to the server while checking the fingerprint: the server's key is pinned from the
   first contact, without TOFU and without a PKI to manage. It presents the secret and its public key.
4. The server registers the raidlet: either automatically (`--auto-approve`), or pending
   `raidee raidlet approve`. The token is consumed.
5. After that: outbound TLS connection with mutual authentication, missions signed by the server
   and results signed by the raidlet. Revocation: `raidee raidlet revoke`.

## In-cluster raidlet

One pod per cluster, which serves **several targets**: the Kubernetes API, internal monitoring, the
cluster's databases and Redis, and internal network probes ("the comms"). Chart: `deploy/helm/raidlet`.

```yaml
# values-prod-1.yaml
cluster: prod-1
targets:
  k8s: { enabled: true }
  prometheus:   { url: http://prometheus-operated.monitoring:9090 }
  alertmanager: { url: http://alertmanager-operated.monitoring:9093 }
  loki:         { url: http://loki-gateway.logging }
  postgres:
    billing: { host: pg-billing.payments:5432, db: billing, credsSecret: pg-billing-ro }
  redis:
    cache:   { host: redis.cache:6379, credsSecret: redis-ro }
probe:
  allow: ["*.svc.cluster.local:*"]
networkPolicy:
  apiServerCIDRs: ["10.0.0.1/32"]   # kubectl get endpoints kubernetes -n default
nodeAgent: { enabled: false }
```

`raidlet discover` (run inside the cluster) **suggests** the internal monitoring URLs, by detecting
services through their standard labels. Nothing is enabled unless it appears in the values.

What the chart guarantees:

| Element | Guarantee |
|---|---|
| RBAC | built-in **`view`** ClusterRole: read-only, **no secrets**, no `exec`, no ephemeral containers |
| NetworkPolicy | **generated from the declared targets**: DNS, raidee-server, k8s API and the targets' `namespace:port`, nothing else. **No ingress.** It is a second barrier, enforced by the CNI. |
| Pod | non-root, read-only root filesystem, all capabilities dropped, seccomp `RuntimeDefault`, no `hostNetwork` or `hostPID` (Pod Security `restricted`) |
| Database credentials | Secrets **in the `raidee` namespace** (read-only account provided by the database team), mounted read-only; the server never sees them |
| Identity | 1 replica; private key in a Secret generated once and then kept (`lookup`, `helm.sh/resource-policy: keep`): a restart or an upgrade keeps the same identity, without a new enrollment |

Limits to be aware of:
- **Default-deny namespaces**: the target must accept traffic coming from the `raidee` namespace.
  You open what you declare.
- **The network viewpoint is the raidlet's**, not that of the failing pod. Testing from *that*
  pod requires `exec` or an ephemeral container, hence a write: `native` ring, with approval.
- **Node view** (`nodeAgent.enabled`): a DaemonSet that mounts each node's `/var/log` and `/proc`
  read-only. `hostPath` requires a more permissive Pod Security: disabled by default.

## raidlet on an SSH server

`raidlet install --preset node`:
- creates the `raidlet` user;
- writes `/etc/raidlet/raidlet.toml` (commented);
- installs the hardened unit `deploy/systemd/raidlet.service`: sole capability `CAP_DAC_READ_SEARCH`,
  read-only system, CPU, memory and task limits;
- enrolls, starts, then runs `raidlet selftest`.

`--dry-run` displays everything without writing anything.

## "obs" raidlet (Grafana, Graylog)

Anywhere, as long as it can reach the backends: small VM, container, or pod in a tooling cluster.
- **Grafana**: **Viewer** service account. Queries go through `/api/ds/query` and the datasource
  proxy, which covers Prometheus, Loki and the other datasources behind Grafana.
- **Graylog**: user with the **Reader + `raidee-search`** roles (`searches:relative`,
  `searches:absolute`, `searches:keyword`, stream read), access token. raidee only uses
  `GET /api/search/universal/relative` (still present in 6.1).
- Grafana datasources are **discovered at install time and then frozen**: one target per
  Prometheus or Loki datasource, plus `grafana-alerts`.

Endpoints are allowed **one by one**, not per HTTP method, and query cost is capped.

## Behind a bastion with a flow break

`raidlet gen authorized-keys <key>` produces the line `command="raidlet stdio",restrict …`. The
server opens a session through the bastion and speaks the protocol over stdio; the bastion
authenticates, records and attributes the session.

## The server

- **systemd**: `raidee server init` installs `deploy/systemd/raidee-server.service` (DynamicUser, no capability).
- **container**: `deploy/compose/raidee-server.compose.yaml` (read-only, non-root, `cap_drop: ALL`).
- **Kubernetes**: chart to come.

A single TLS port: `/api/v1`, `/mcp`, `/raidlet`, `/hooks/<source>`. The server **holds no
credentials to production or to observability** (I11) and executes nothing (I2).

The TLS listener accepts **hybrid post-quantum key exchange only** (P-384 + ML-KEM-1024 or
X25519 + ML-KEM-768, TLS 1.3, [ADR 0028](adr/0028-echange-de-cles-hybride-post-quantique.md)).
Signatures are hybrid too (Ed25519 + ML-DSA-87,
[ADR 0029](adr/0029-signatures-hybrides-post-quantiques.md)).

Upgrading from 0.4: set `allow_classical_tls = true` under `[server]`, upgrade the server, then the
raidlets and CLIs, then remove it. Existing keys are completed in place (same Ed25519 identity,
no re-enrollment); `raidee raidlet ls -o json` shows each raidlet's `key` (`hybrid` / `ed25519`).
Keys mounted read-only (Secrets) are not completed: replace them with hybrid ones.

### Behind a TLS-terminating proxy (ingress) — ADR 0025

```toml
[server]
url = "https://raidee.example.internal"            # public URL, through the proxy
listen = "0.0.0.0:8443"                            # TLS, self-signed: raidlets connect here (pinned)
listen_http = "0.0.0.0:8080"                       # plain HTTP, for the proxy only; never /raidlet
raidlet_url = "https://raidee-server.raidee.svc:8443"  # carried by join tokens
```

Clients then trust the proxy's certificate authority instead of pinning:

```sh
raidee login https://raidee.example.internal --ca system --token-file admin.token
raidee login https://raidee.example.internal --ca corp-ca.pem --token-file admin.token
```

Restrict `listen_http` to the proxy (network policy): bearer tokens cross it in clear. Raidlets
never go through the proxy: their authentication is bound to the server's certificate.

### Storage: SQLite, SQLite replicated to S3, or PostgreSQL

By default the server keeps its state (users, token hashes, raidlets, groups, policies, inbox,
mission outputs, hash-chained audit) in `<data_dir>/raidee.db` (SQLite). On a platform **without
persistent volumes**, an `emptyDir` would lose all of it, the audit included, at each restart.
Two ways out: an encrypted SQLite database **continuously replicated to S3**
([ADR 0026](adr/0026-sqlite-chiffre-et-replique-s3.md)), or PostgreSQL
([ADR 0022](adr/0022-stockage-postgresql.md)).

#### SQLite replicated to S3 (no volume, no database server)

1. On a workstation: `raidee server init`, then add `[server] secrets_dir`,
   `[storage.encryption]` and `[storage.replica]` ([configuration](config.md#encryption-and-replication-of-the-sqlite-database-adr-0026));
   generate the master key with `openssl rand -hex 32`.
2. `raidee server db encrypt`, then `raidee server db replica seed`: the database (with the first
   admin) becomes generation 1 in the bucket.
3. Put `tls.crt`, `tls.key`, `signing.key`, the master key and the S3 keys in Secrets mounted
   read-only; `data_dir` is an `emptyDir`. **One replica, `strategy: Recreate`**, and a
   `terminationGracePeriodSeconds` above 10 s + `shutdown_flush_timeout_s`.
4. At each start the pod restores the database from the bucket, publishes a new generation,
   then ships committed transactions every `interval_ms`. On SIGTERM it ships the tail before
   exiting. `raidee server db replica status` lists the generations; `raidee server db replica
   restore --to <dir>` makes an offline copy (still encrypted, same key).

Give the S3 key access to its prefix only: whoever can write there can roll the database back.
If a second server writes to the same prefix, the first one stops (exit code 75).

#### PostgreSQL

1. Have the database created from `deploy/postgres/` (sql-migrate migrations, `meta.json` to
   complete with your owners and zones). In development: `raidee server db migrate`.
2. Give the server its credentials **as a file or an environment variable**, never in
   `server.toml` (a `dsn`, `url` or `password` key there is refused):

   ```toml
   [storage]
   backend = "postgres"
   credentials_file = "/run/secrets/raidee-db/credentials.json"
   # {"type": "postgresql", "user": "…", "password": "…", "database": "raidee",
   #  "ssl": true, "writers": ["db-1.example.internal:5432"]}
   # or: dsn_file = "/run/secrets/raidee-db/dsn"   or: dsn_env = "RAIDEE_DB_DSN"
   tls = "verify-full"        # default: TLS required, chain and host name verified
   # ca_file = "/etc/raidee-server/db-ca.pem"   # default: the system roots
   ```

3. `raidee server db status` must say "up to date"; then `raidee server admin user-add <admin>`
   (the users of a SQLite install are not migrated) and `raidee server serve`.

At startup the server refuses a database whose schema is behind or ahead of its binary, whose
append-only protections are disabled, or that it cannot reach: apply the migrations **before**
deploying a binary that needs them. Several writers are allowed (`writers`): the server connects to
the one that accepts writes. The database role needs `SELECT, INSERT, UPDATE, DELETE` and should
not own the tables. `data_dir` still holds the signing key, the TLS certificate and published
releases.
