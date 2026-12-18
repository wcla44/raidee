# Security invariants

What must **always** be true. Each invariant states how it is checked. A change that weakens one
requires an ADR.

| # | Invariant | Checked by |
|---|---|---|
| I1 | **No write capability exists in a diagnostic raidlet.** `Effect` has no write variant; no capability exposes a mutating operation. | type `raidee_proto::Effect`; review of `raidee-caps`; attack suite |
| I2 | **The server executes nothing.** It can neither read a target nor launch a process on behalf of an agent. | `scripts/check-layering.sh` (dependency graph) |
| I3 | **A zone's credentials never leave it.** The raidlet holds them (by reference: a file or an environment variable; see `docs/config.md`); they are sent neither to the server nor to the LLM. | review; redaction tests |
| I4 | **Every mission is signed, addressed, short-lived and single-use.** The raidlet rejects an invalid mission whatever its origin. | raidlet tests (expired, replayed, wrong recipient, invalid signature) |
| I5 | **All output is redacted at the source**, in the raidlet, before leaving the zone. | redaction tests |
| I6 | **A plugin acts on the world only through its capability handles.** | built-in plugins: `check-layering.sh` + clippy `disallowed-methods`; out-of-tree plugins: by construction (WASM module whose only imports are the host's capability dispatcher, ADR 0024), `raidee-plugin-host` attack tests, `tests/redteam/plugins.sh` |
| I7 | **Fail-closed.** Unknown, ambiguous, unverifiable: rejected. Critical protection inactive: the raidlet rejects every mission. | self-test at the start of each stream; tests |
| I8 | **Everything is audited on both sides** (server and raidlet), in a hash-chained log. | audit tests, on SQLite and PostgreSQL (append-only triggers, `UPDATE`/`DELETE`/`TRUNCATE` refused; PostgreSQL: unforkable chain, startup refused if a protection is disabled) |
| I9 | **The `native` ring requires a per-mission approval, bound to the exact script** (signed hash): human and four-eyes by default; by the `danger` policy only if an admin has set it for the raidlet or its group; never if the policy is `off` or if the target has not enabled it locally (ADR 0015). The raidlet never writes: it hands over to `raidee-executor`, which re-checks everything and executes only once. | `raidee_trust::check_approval`; server tests (transitions, policies), raidlet and `raidee-executor` tests; `tests/redteam/inbox.sh` |
| I11 | **The server holds no credentials to prod or to observability.** It signs, routes and audits; credentials stay in the raidlets. | review; server configuration with no target credential field |
| I10 | **A target cannot reach another target's capabilities**, even within the same raidlet. | `CapSet` per mission; tests |

## What "without side effects" means

*No persistent change of state of the target or of its services, and a bounded impact on its
resources (CPU, memory, I/O, network).*

What remains, by nature, and is accepted:
- the traces in the audit and in the systemd journal;
- `atime`s;
- the resources consumed, under a cap;
- the traffic of `probe` probes, to allowed destinations.
