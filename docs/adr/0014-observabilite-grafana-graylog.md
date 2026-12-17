# 0014 — Log sinks (Loki, Graylog) and Grafana preset with frozen discovery

- **Status**: accepted
- **Date**: 2026-12-16

## Context
The "obs" raidlet must read the centralized metrics, logs and alerts behind Grafana,
as well as Graylog. Grafana can relay to its datasources; Graylog has a search API.

## Decision
- **`logs-ro`**, `loki` backend: only `GET …/loki/api/v1/query_range`, directly or through
  Grafana's datasource proxy (**Viewer** service account token).
- **`logs-ro`**, `graylog` backend: only `GET /api/search/universal/relative`, with the access
  token of a user who has the Reader and `raidee-search` roles (`searches:relative`,
  `searches:absolute`, `searches:keyword`, read access to one stream). Graylog 6's Reader role is not
  enough for the search API.
- **Caps**: window ≤ 24 h, ≤ 5,000 entries, timeout of 30 s, response ≤ 16 MiB.
- **`grafana` preset**: at install time, the datasources are **discovered** (GET
  `/api/datasources` with the Viewer token), then **frozen** in the configuration (one target per
  Prometheus or Loki datasource, plus `grafana-alerts`). Nothing is silently added later: the
  configuration remains the ceiling.
- **Tokens**: copied into `/etc/raidlet/creds` (`0640 root:raidlet`). The obs raidlet has no
  `vfs`: no mission can read them.

## Consequences
- Three barriers on the Grafana side: our endpoint list, the Viewer role (verified: datasource
  creation refused) and Grafana's Prometheus proxy, which itself refuses POSTs outside its list
  (`/-/quit`, `delete_series`).
- A new Grafana datasource requires re-running `raidlet install` (or `raidlet init`): this is
  intended.
