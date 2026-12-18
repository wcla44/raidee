# 0022 — PostgreSQL storage for the server

- **Status**: accepted
- **Date**: 2026-12-18

## Context

`raidee server` keeps all its state in SQLite (`<data_dir>/raidee.db`): users and token hashes,
join tokens, raidlets, groups, placements, write policies, the proposal inbox, mission outputs and
the hash-chained audit log (invariant I8).

Some target platforms, notably managed Kubernetes clusters, offer **no persistent volume**. They
do offer managed PostgreSQL databases, whose schema is applied by the platform from versioned
migration files (sql-migrate format), never by the application. On such a platform:

- SQLite on an `emptyDir` loses everything at each pod restart: users, enrollments, policies, and
  above all the audit log, which is the one thing that must survive;
- the platform's database team reviews schemas against house rules (surrogate keys, bounded
  strings, `updated_at` maintained by a trigger, indexed foreign keys, no DDL from the
  application…).

SQLite remains the right choice for a single-host install, for the tests and for the testbed: no
service to run, nothing to configure, and existing installs must keep working untouched.

## Decision

The server gets a second storage backend, PostgreSQL, selected in `server.toml`. SQLite stays the
default.

1. **Configuration.** An optional `[storage]` section: `backend = "sqlite" | "postgres"`. For
   PostgreSQL, exactly one credentials source: `dsn_file`, `dsn_env`, or `credentials_file` (the
   JSON shape of the platform's secret store: `type`, `user`, `password`, `database`, `ssl`,
   `writers`). A DSN or password **in clear in `server.toml` is refused** (`dsn`, `url`,
   `password` keys are rejected with a message), as is any unknown key (a typo must not silently
   fall back to SQLite on an ephemeral disk). Absent section: SQLite, as before.
2. **TLS.** rustls with the `ring` provider (no OpenSSL, no native-tls). TLS is required by
   default (`tls = "verify-full"`): no `prefer` fallback to clear text, certificate chain **and**
   host name verified, against the system roots or `ca_file`. The `sslmode` of a DSN is
   overridden. Clear text only on explicit request (`tls = "disable"`) or over a Unix socket. If
   the platform secret says `ssl: false`, the server refuses to start unless `tls = "disable"` is
   written explicitly.
3. **Schema = the platform's migrations.** `deploy/postgres/` holds `meta.json` and `v0001.sql`…
   in sql-migrate format, written against the platform's database design rules (reviewed with its
   checklist, see `deploy/postgres/README.md`). The PostgreSQL schema is a redesign, not a copy of
   the SQLite one: BIGINT identity keys with the API names as UNIQUE columns, foreign keys to
   surrogate ids (raidlets are rows before they enroll, so placements and overrides are real
   foreign keys), policies as an exclusive arc (`group_id` xor `raidlet_id`), `TIMESTAMPTZ`,
   bounded `TEXT`, `CHECK` enums, JSONB for the audit detail and proposal results, `BYTEA` for raw
   mission outputs (they may contain NUL), one shared `updated_at` trigger.
4. **The server runs no DDL in production.** At startup it reads `gorp_migrations` (sql-migrate's
   tracking table) and **refuses to start** if the database is behind or ahead of the migrations
   embedded in the binary, if the append-only triggers of `audit_entries` / `mission_outputs` are
   missing or disabled, or if the `default` group is missing. For development, tests and the
   testbed, `raidee server db migrate` applies the same embedded files the way sql-migrate does
   (one transaction per file, one `gorp_migrations` row per file), so both paths are
   interchangeable; `raidee server db status` shows the state.
5. **Append-only, enforced by the database.** `audit_entries` and `mission_outputs` reject
   `UPDATE`, `DELETE` **and `TRUNCATE`** (row and statement triggers). The audit chain cannot fork:
   `prev_hash` is `UNIQUE`, and writers serialize on a transaction-level advisory lock. The hashed
   body is computed in Rust from `(unix seconds, principal, event, detail)` exactly as for SQLite;
   `created_at` stores that exact second (no default), and verification derives it back, so the
   same verification code serves both backends. serde_json re-serializes `detail` with sorted keys,
   which makes the hash independent of JSONB's own key order and number formatting.
6. **Architecture.** The `Store` API used by the handlers is unchanged and synchronous. Behind it,
   an internal `Backend` trait has two implementations. Rules that do not depend on the engine are
   written once in `store/mod.rs` (name validation, token generation, audit body and chain
   verification, the enrollment decision, policy resolution); the inventory reconciliation is
   written once against a small `InvTx` trait that each backend implements on its own transaction.
   The PostgreSQL backend uses the synchronous `postgres` crate **on a dedicated OS thread** that
   owns the connection (that crate runs its own runtime and panics inside a tokio worker): `Store`
   methods send a job and block on the reply, exactly as they blocked on the SQLite connection
   mutex before. A lost connection fails the current job (never replayed: a write whose commit is
   unknown is not retried) and the next job reconnects.
7. **Tests.** The store and inventory tests run against both backends (`both!` macro). The
   PostgreSQL variants are `#[ignore]`d by default and run by `scripts/pg-test.sh`, which starts a
   throwaway PostgreSQL (`initdb`, Unix socket, random port), exercises the CLI path (`init`,
   `db migrate`, `db status`, `admin`), runs `cargo test -- --include-ignored` with
   `RAIDEE_TEST_PG_DSN`, then removes everything. Each PostgreSQL test gets its own schema.

## Alternatives considered

- **SQLite on `emptyDir`.** Loses the audit log and every enrollment at each restart. Rejected:
  I8 would hold only until the next reschedule.
- **SQLite + Litestream to object storage.** Keeps a single engine, but adds a sidecar, an object
  store with its credentials, and a restore step at startup; a crash loses the last seconds of
  audit, and two replicas would corrupt the database. The platform's managed PostgreSQL already
  provides backups, PITR and failover.
- **Async rewrite of the store on `tokio-postgres`.** Cleaner in principle (no blocked worker),
  but every handler and the SQLite backend would change at once, for a server whose load is a few
  requests per second. The dedicated thread keeps the `Store` API, keeps today's blocking profile,
  and can be replaced later without touching the schema.
- **One SQL text for both engines (query builder or ORM).** The two schemas differ on purpose (the
  PostgreSQL one follows the platform's rules, the SQLite one keeps backward compatibility), so a
  shared SQL text would constrain one to the other; sharing the *rules* in Rust instead keeps the
  security logic in one place.
- **Let the server apply its own migrations in production.** Simpler to operate, but the platform
  forbids DDL from applications, and a server that mutates its schema at startup is one that can
  silently downgrade its own protections. The startup check is the fail-closed counterpart.

## Consequences

- Two backends to keep equivalent: every store test runs on both; `make test-pg` runs them.
- A new migration file for every schema change, never editing a merged one; the binary embeds the
  list and refuses any other state, so a deployment must apply migrations **before** rolling out
  the binary that expects them (and a rollback of the binary needs a rollback of the schema).
- No data migration tool from SQLite to PostgreSQL yet: switching an existing install starts from
  an empty database (users and enrollments recreated; the old audit stays in the SQLite file).
- Strings containing U+0000 cannot be stored by PostgreSQL in `TEXT`/`JSONB`: such a write fails
  (fail-closed). Mission outputs are `BYTEA` and keep NUL bytes; in a proposal's informative
  `result`, NUL is replaced by U+FFFD (the exact output is in `mission_outputs`).
- A slow database blocks a tokio worker for the duration of a call (as SQLite did); statements are
  bounded (`statement_timeout` 30 s, `lock_timeout` 10 s, `connect_timeout` 10 s by default).
- The database role used by the server needs `SELECT, INSERT, UPDATE, DELETE` on the tables, and
  should not own them: the owner can disable the append-only triggers (the startup check would
  then refuse to start, but only at the next start).
- `data_dir` still holds the server's signing key, TLS certificate and published releases: on a
  platform without persistent volumes they must come from secrets (out of scope here).
