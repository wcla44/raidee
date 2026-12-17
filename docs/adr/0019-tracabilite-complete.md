# 0019 — Everything that happens is recorded: outputs, denials, disconnections, feed history

- **Status**: accepted
- **Date**: 2026-12-17

## Context
The hash-chained audit log already recorded missions (full script), results (exit code, sha256
of stdout), proposals and decisions, policies, users, tokens, enrollments and raidlet
connections. Four things were not kept: the **output** of missions (only its hash), raidlet
**disconnections**, **denied** attempts by authenticated users, and the web UI's activity feed,
which lived only in memory and started empty on every page load.

## Decision
- **Mission outputs** (stdout, stderr, truncation flag, redaction count, duration, the raidlet's
  audit hash) are stored in `mission_outputs`, one row per mission, append-only (SQLite triggers
  forbid `UPDATE` and `DELETE`). Outputs are those the raidlet returned, **already redacted at
  the source**. The audit entry `mission.result` keeps the sha256 of stdout and stderr: any later
  change to a stored output is detectable. If the output cannot be stored, the API call fails
  (fail-closed) rather than returning a result without a trace.
- Reading an output (`GET /api/v1/missions/{id}`, `raidee mission <id>`, "Show output" in the
  web UI) is allowed to **admins and to the mission's author**, and each read is audited
  (`mission.output_read`).
- **Denials**: every role check that fails for an authenticated user is audited
  (`access.denied`: who, which action, required role, their role, token id). Unknown or missing
  tokens are not audited: otherwise anyone could fill the log.
- **Raidlet disconnections** are audited (`raidlet.disconnected`, with the reason).
- **Feed history**: `GET /api/v1/events/history` replays the latest audit entries of a **closed
  list** of event types — exactly those already broadcast live to every authenticated user —
  in the live format (scripts truncated to 200 characters, no outputs). The web UI loads it on
  connection, so the feed no longer starts empty. Everything else stays admin-only
  (`GET /api/v1/audit`).

## Alternatives considered
- **Outputs inside the audit chain**: makes the chain heavy and puts sensitive output in every
  audit export; a separate append-only table linked by hash gives the same tamper evidence.
- **Outputs readable by every role**: outputs are production data; viewers see that a command
  ran and its exit code, not what it printed.
- **Auditing unauthenticated failures**: a log-flooding vector; they stay in the server's logs.

## Consequences
- `raidee.db` now holds command outputs: it becomes a more sensitive file (permissions 0600 in a
  0700 directory, backups to be treated accordingly). Size grows with usage: at most
  `max_output_bytes` per stream and per mission. There is no retention yet; deleting old outputs
  will need a new decision (the triggers forbid it by design).
- Attack cases: `crates/raidee-server/src/store.rs` (tests) and `tests/redteam/audit.sh`.
