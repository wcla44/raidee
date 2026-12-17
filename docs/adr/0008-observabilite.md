# 0008 — Observability: read-only targets and incoming alerts

- **Status**: accepted
- **Date**: 2026-12-16

## Context
A diagnosis often starts with an alert, then metrics and centralized logs, before
going down to a node or a service. These backends have read APIs, but also
write or admin endpoints: deleting Prometheus series (`/api/v1/admin`),
`/-/quit` if lifecycle is enabled, `_delete_by_query` in OpenSearch, deletion in Loki,
creating silences in Alertmanager. And an overly heavy query can degrade them.

## Decision
- Three read capabilities: `metrics-ro` (Prometheus API), `logs-ro` (Loki, OpenSearch/Elasticsearch)
  and `alerts-ro` (Alertmanager, Grafana alerting). Each allows only **listed read
  endpoints**, caps the **cost** of queries, and uses a Viewer token held by the raidlet.
- An `obs` plugin with the `promq`, `logq` and `alerts` tools, in JSON Lines.
- Alerts **come in** through an authenticated webhook on the server, are deduplicated, rate-limited,
  routed to targets by a **topology** (labels → targets), and trigger a
  read-only pre-diagnosis (v4).
- raidee **never** acknowledges, silences or modifies anything in the alerting.

## Alternatives considered
- Exposing the raw API via `http`: the endpoint list and cost caps would have to be redone
  for each target, and outputs would not be uniform.
- Making raidee a monitoring system: one already exists; raidee consumes it.

## Consequences
The topology configuration becomes an artifact to maintain (ideally generated from
the inventory). Observability moves to v1, before k8s, SQL and Redis, because it is the most frequent
and least risky entry point.
