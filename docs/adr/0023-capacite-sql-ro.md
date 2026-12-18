# 0023 — `sql-ro` capability (PostgreSQL, read-only)

- **Status**: accepted
- **Date**: 2026-12-18

## Context
`sql-ro` has been listed in the architecture and in `docs/config.md` since the start, but it was
never implemented. A database incident (locks, bloat, replication lag, a runaway query) cannot be
diagnosed from the node or from metrics alone: the agent needs `pg_stat_activity`, `pg_locks`,
`pg_stat_user_tables`, and sometimes a query of its own.

SQL is the hardest "read" surface so far. A statement that starts with `SELECT` can still:
call a function that writes; take row locks (`FOR UPDATE`); advance a sequence (`nextval`);
kill or cancel another session (`pg_terminate_backend`, `pg_cancel_backend`); reload the
configuration; read or write server files (`pg_read_file`, `lo_export`, `COPY … TO PROGRAM`);
open a connection elsewhere (dblink); or simply run for hours. A `READ ONLY` transaction stops
the transactional writes but **not** the non-transactional effects. No single protection is
enough.

## Decision
A `sql-ro` capability in `raidee-caps` (`sql.rs`) for PostgreSQL, with five independent layers.
Each one is security code, commented with what it prevents:

1. **`READ ONLY` transaction, never committed.** Each request opens a fresh connection (startup
   options `default_transaction_read_only=on`, `statement_timeout`, `lock_timeout`,
   `idle_in_transaction_session_timeout`), runs `START TRANSACTION READ ONLY` plus the same
   limits as `SET LOCAL`, and always ends with `ROLLBACK`. `COMMIT` is never sent. Before the
   agent's statement, the capability checks that `transaction_read_only` is `on`; the check
   query also takes the transaction snapshot, after which PostgreSQL refuses to switch the
   transaction to read-write.
2. **A single statement, from a read family.** The statement is prepared through the extended
   query protocol, which rejects several statements. On top of that, a lexer (string literals,
   `E''`, quoted identifiers, dollar quoting, nested comments) refuses any `;` outside a literal
   (except trailing ones), anything unterminated, and any first keyword other than `SELECT`,
   `WITH`, `VALUES`, `TABLE`, `SHOW`, `EXPLAIN`. `SELECT`-like statements are executed **as a
   subquery** (`SELECT c1::text, … FROM (<statement>) AS q(c1, …)`): a data-modifying `WITH`
   and `SELECT … INTO` are not valid there, and every value comes back as its server-side text
   form, whatever its type.
3. **Bounded cost and output.** `statement_timeout` (default 5 s, capped at 60 s),
   `lock_timeout` (≤ 1 s), rows read through a portal limited to `max_rows + 1` (default 1,000,
   capped at 100,000), bytes capped (default 4 MiB, capped at 16 MiB), one request at a time per
   target, TCP user timeout and keepalives. Truncation is reported to the tool, which prints it
   on stderr.
4. **Account check at every connection, fail-closed.** In the same transaction, before the
   agent's statement, one query lists what would let the role bypass `READ ONLY`. The request is
   refused, with the list, if the role:
   - is superuser, or has `CREATEROLE`, `CREATEDB`, `REPLICATION` or `BYPASSRLS`;
   - is a member (`MEMBER`, so `SET ROLE` counts) of `pg_signal_backend`, `pg_write_all_data`,
     `pg_write_server_files`, `pg_execute_server_program`, `pg_read_server_files`,
     `pg_checkpoint`, `pg_create_subscription`, `pg_signal_autovacuum_worker`,
     `pg_use_reserved_connections`, `pg_maintain`, of another **login** role, or of any role
     with one of the attributes above;
   - holds `INSERT`/`UPDATE` (table **or column** level), `DELETE` or `TRUNCATE` on any
     relation outside the system catalogs (tables, views, materialized views, foreign tables),
     or `UPDATE` (`setval`) on a sequence;
   - can execute one of a list of functions with non-transactional effects that are gated by
     `EXECUTE` (`pg_reload_conf`, `pg_rotate_logfile`, `pg_switch_wal`, `pg_promote`, backup
     and stats-reset functions, `lo_import`, `lo_export`, `pg_read_file`, `pg_ls_dir`, adminpack
     file functions, WAL replay control, replication origins…), any `SECURITY DEFINER`
     function outside the catalogs, any `dblink*` function, or has `USAGE` on a foreign server.

   The raidlet's self-test runs the same check at startup: a target whose account is refused is
   reported **degraded** with the reason (`raidlet selftest`, the `hello` to the server), and
   every request to it is refused until the account is fixed.
5. **Destination fixed by configuration.** Host, port, database and role come only from the
   target's configuration (DSN, DSN secret, or managed-database credentials file). No tool argument
   can name a database, a host or a DSN. The password is never in `raidlet.toml` (a DSN with a
   password is refused at load time): it is read by reference (`password_file`,
   `password_env`, `dsn_file`, `dsn_env`, `credentials_file`) at each connection, and removed
   from every error message.

TLS is mandatory and verified (`verify-full`: certificate chain against `ca_file` or the system
bundle, and host name) unless the target explicitly sets `tls = "disable"` (Unix socket, local
listener). rustls with `ring`, like the rest of the workspace; never OpenSSL.

**Threading.** The synchronous `postgres` client runs its own tokio runtime and calls
`block_on`; called from an async tokio worker it would panic. The raidlet runs missions in
`spawn_blocking`, where it is safe, but the capability does not rely on it: every exchange with
the database happens on a dedicated thread (`std::thread::scope`) with no tokio context. A test
calls the capability from an async tokio task and from `spawn_blocking`.

The tools live in a new plugin, `plugins/sql` (`raidee-plugin-sql`): `sql query`,
`sql activity`, `sql locks`, `sql tables`, `sql databases`, `sql settings`, `sql replication`.
Their fixed queries go through the same capability, with all the same layers; their filters are
bound as text parameters, never concatenated.

## Alternatives considered
- **Trust `READ ONLY` alone.** Does not stop `pg_terminate_backend`, `pg_reload_conf`,
  `lo_export`, `COPY … TO PROGRAM` or dblink. Rejected.
- **Trust the database role alone** (a "read-only" role prepared by the DBA). A role is easy to
  get wrong (a forgotten column grant, a `SECURITY DEFINER` helper, a membership), and nothing
  would tell us. The role remains required, but it is *verified*, at every connection.
- **Parse SQL and allow a list of functions.** A full SQL parser in the security boundary is a
  large attack surface, and function allowlists rot with every extension. The lexer here only
  splits statements and reads the first keyword; the server is the parser.
- **Simple query protocol with text results.** It accepts several statements per message.
  Rejected; the subquery wrapping gives text results with the extended protocol.
- **A long-lived connection pool.** Session state (advisory locks, `set_config(…, false)`,
  temporary objects) would outlive a request. One connection per request costs a handshake but
  starts clean every time.
- **libpq / OpenSSL.** A C dependency and a second TLS stack in a static binary. Rejected.

## Consequences
- The DBA must create a dedicated role (recipe in `docs/config.md`). A too-privileged role makes
  the target degraded, by design; the reason lists what to revoke.
- Accepted residual effects, all bounded by the per-request connection and `statement_timeout`:
  - `pg_advisory_lock` and friends (executable by `PUBLIC`): a session lock held at most until
    the disconnection that ends each request; it can delay an application that uses the same
    key for that long.
  - `pg_terminate_backend` / `pg_cancel_backend` on sessions of the raidlet's **own** role
    (PostgreSQL allows it to any role; other roles are protected by the membership check).
  - `txid_current()` and similar may consume a transaction ID.
  - The load of a heavy query, under `statement_timeout` and one query at a time per target.
  - Temporary files and memory of a large sort, under the server's own limits (`work_mem`,
    `temp_file_limit`).
- A single row larger than `max_bytes` is still received in full by the client before being
  dropped (PostgreSQL sends rows whole); `statement_timeout` and the server's 1 GB field limit
  bound it.
- Functions added later by an extension with a non-transactional effect and `PUBLIC` execute
  would not be caught by the list; the `SECURITY DEFINER` and dblink rules catch the common
  cases. The list must be reviewed when the supported PostgreSQL versions change.
- Attack cases: `crates/raidee-caps/src/sql.rs` (unit, and live tests when
  `RAIDEE_TEST_PG_DSN`/`RAIDEE_TEST_PG_ADMIN_DSN` are set) and `tests/redteam/sql.sh`, which
  starts a throwaway PostgreSQL with `initdb`/`pg_ctl`.
