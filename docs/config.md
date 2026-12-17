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
sql-ro = { dsn = "vault:db/billing-ro", statement_timeout = "5s", max_rows = 10000 }
```

### Observability

```toml
[target.prom-eu]
kind = "prometheus"
caps = ["metrics-ro"]
metrics-ro = { url = "https://prometheus.example.internal", token = "vault:obs/prom-viewer", max_range = "7d", min_step = "15s", max_series = 5000, timeout = "20s" }

[target.loki-eu]
kind = "loki"
caps = ["logs-ro"]
logs-ro = { backend = "loki", url = "https://loki.example.internal", token = "vault:obs/loki-viewer", max_range = "24h", max_lines = 5000, timeout = "30s" }

[target.am-eu]
kind = "alertmanager"
caps = ["alerts-ro"]
alerts-ro = { backend = "alertmanager", url = "https://alertmanager.example.internal" }
```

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

Credentials are always **references** (`vault:`, `file:`, `env:`), never values (I3).
