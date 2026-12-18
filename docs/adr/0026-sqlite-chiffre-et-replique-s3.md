# 0026 — Encrypted SQLite, continuously replicated to S3

- **Status**: accepted
- **Date**: 2026-12-18

## Context
The server's state (users, token hashes, raidlets, groups, policies, inbox, mission outputs,
hash-chained audit) lives in SQLite under `data_dir`. ADR 0022 added PostgreSQL for platforms
without persistent volumes, but some of them offer neither a persistent volume nor a managed
database close enough to be worth the dependency, while an S3-compatible object store is
always there. Two problems with SQLite on such a platform:

1. the disk is ephemeral (`emptyDir`): a restart loses everything, the audit included;
2. the database (and any copy of it) is in clear on a disk and in backups we do not control.

## Decision
The SQLite engine gains, as options of `[storage]` with `backend = "sqlite"`:

- **`[storage.encryption]`: at-rest encryption** of the database and its WAL, page by page, by
  [SQLite3MultipleCiphers](https://github.com/utelle/SQLite3MultipleCiphers) (sqlite3mc), which
  replaces the SQLite that rusqlite used to bundle. Ciphers: `aegis` (AEGIS-256, default),
  `chacha20` (ChaCha20-Poly1305), `sqlcipher` (AES-256-CBC + HMAC-SHA512). No OpenSSL.
  The 256-bit master key comes from a file or an environment variable, never `server.toml`; the
  database key is derived from it (HKDF-SHA256, context `raidee/v1/server-db`).
- **`[storage.replica]`: continuous WAL shipping to S3**, restore at startup when the local disk
  is empty. Requires encryption: no copy of the database leaves the server in clear.

### Build
The amalgamation comes from the `sqlite3mc-src` crate (upstream release byte for byte, checksum
pinned by `Cargo.lock`, upstream `SHA256SUMS` signed). `crates/raidee-server/build.rs` compiles it
into `libsqlite3.a`; rusqlite is taken **without** `bundled`, and `.cargo/config.toml` (plus the
flake) sets `SQLITE3_NO_PKG_CONFIG=1` so that libsqlite3-sys never picks a system SQLite. The
server checks at startup that the linked SQLite is sqlite3mc (`sqlite3mc_version()`) before
keying: on a plain SQLite, `PRAGMA key` would be silently ignored and the database written in
clear.

### The descriptor rule
Next to the database, `raidee.db.key` records `{cipher, key_id, kdf, context}` — never the key.
Its **presence is the rule**: present, the database is encrypted; absent, it is in clear. A
database in clear with encryption configured, an encrypted one without it, another `key_id` or
another cipher: startup is refused with an explicit message, never a fallback to clear text.
`raidee server db encrypt` encrypts an existing database in place (server stopped).

### Layout in the bucket
```text
<prefix>/CURRENT                         {"v":1,"generation":"00000007-1a2b3c4d"}
<prefix>/gens/<gen>/meta.json            the generation's encryption descriptor
<prefix>/gens/<gen>/base.db              raw copy of the (encrypted) database file
<prefix>/gens/<gen>/wal/0000000000.seg   committed WAL bytes, in order
```

- The server owns checkpointing (`wal_autocheckpoint=0`): during a generation the database file
  does not move and the WAL only grows. Every `interval_ms` (default 1 s) the bytes appended to
  the WAL since the last shipment, cut at the end of the last **committed** transaction of the
  current WAL cycle (frame salts), are shipped as the next segment. sqlite3mc leaves WAL frame
  headers in clear and encrypts pages: segments ship as they are, never decrypted.
- **Rotation** (new generation): at each startup, when the shipped WAL exceeds
  `generation_size_mib` (default 64), or when the WAL was reset behind our back. Under the
  connection lock: read the WAL tail, `wal_checkpoint(TRUNCATE)`, copy the database file. Then, in
  order: last segment of the old generation, `meta.json`, `base.db`, and only then `CURRENT`. A
  restore never sees an incomplete generation. `generations_retained` (default 3) older
  generations are kept; older ones are deleted, `meta.json` last.
- **Restore**: `CURRENT` → `meta.json` (checked against the configured key) → contiguous
  segments → `base.db` + concatenated segments as `raidee.db-wal`; SQLite replays the WAL and
  verifies its checksums at open; `PRAGMA quick_check` must say `ok`.
- **Shutdown**: on SIGTERM/SIGINT the server stops accepting connections (10 s drain), ships the
  WAL tail, then exits: no committed transaction lost. A hard kill loses at most `interval_ms`.

### Starting up (fail-closed)
| bucket | local disk | action |
|---|---|---|
| empty | empty | new database, generation 1 |
| empty | database | the local database becomes generation 1 (seed) |
| `CURRENT` = what this server last published (`raidee.db.replica`) | database | start from the local database (it is at least as recent) |
| `CURRENT` = anything else | database | local database **set aside** (`*.stale-<ts>`, never deleted), restore |
| `CURRENT` | empty | restore |
| objects but no `CURRENT`, `CURRENT` unreadable, S3 unreachable, gap in the segments, wrong key | — | refuse to start; nothing written |

The first generation is published **before** the server serves: a server whose database is not
yet safe in the bucket fails at once, not silently.

### One writer per prefix
Generation names carry a random suffix (two servers never write the same object). Each server
knows which generation `CURRENT` must name; it checks before every `CURRENT` write and every ten
intervals. If another server took over, it stops (exit code 75) rather than diverge alone.
Deploy with `strategy: Recreate` (one replica): during a rolling update the new pod would take
over a database the old one is still writing, and the old one's last writes would be lost.

### Commands
`raidee server db encrypt`, `raidee server db replica status | seed | restore --to <dir>
[--generation <gen>]`. Bootstrap of a pod without volume: `raidee server init` on a workstation,
add the two sections, `db encrypt`, `db replica seed`; the pod then restores from the bucket.
`data_dir` no longer needs to hold the keys: `[server] secrets_dir` points at `tls.crt`,
`tls.key` and `signing.key` (a mounted Secret).

### S3 client
`rusty-s3` signs (SigV4, presigned URLs, no I/O); the transport is the existing blocking
reqwest + rustls (system roots or `ca_file`; `http://` only with `insecure_http = true`;
redirects refused). Presigned URLs are credentials while valid: no error message carries one.
Access and secret keys come from files or environment variables.

## Alternatives considered
- **Litestream as a sidecar**: same design, but a second process, written in Go, that does not
  speak sqlite3mc's encrypted pages (it would replicate them, but could not check or restore
  them on its own terms), and no say in our checkpointing or shutdown. A sidecar also cannot
  stop the server when another writer takes over.
- **Periodic full snapshots (Online Backup API) to S3**: simple, but the loss window is the
  period, and each snapshot re-uploads the whole database.
- **Encrypting only what is shipped** (pure-Rust AEAD over segments, SQLite in clear on disk):
  no C dependency, but the database stays in clear on the node and in its backups, and the
  shipped bytes would have to be re-cut into envelopes.
- **Vendoring the sqlite3mc amalgamation in the repository**: 13 MB of C to review on every
  update; the `sqlite3mc-src` crate carries the same bytes with an upstream signature check.
- **`bundled-sqlcipher` of libsqlite3-sys**: needs OpenSSL (vendored or system) in a static musl
  build; sqlite3mc does not.
- **AWS SDK**: very large, async, its own TLS stack; we need four calls.

## Consequences
- The server links C code we did not have before (sqlite3mc, ~14 MB of source); its updates come
  through `sqlite3mc-src` and `Cargo.lock`.
- `make ci` needs no new tool: the replication tests run against an in-process fake S3. End to end
  with a real S3 (Garage, SigV4 checked): `tests/redteam/replica.sh`.
- **Not protected**: someone holding the master key; someone with **write** access to the bucket
  can roll the database back (point `CURRENT` at an older generation, drop trailing segments,
  replay old pages: authentication is per page, not global). A missing **trailing** segment cannot
  be told from one not yet shipped. The audit hash chain (ADR 0019) still detects rewritten
  history, not truncated history. Give the server's S3 key access to its prefix only, and keep
  bucket versioning or object lock if rollback matters.
- Key rotation (`PRAGMA rekey` to a new `key_id`) is not implemented: another `key_id` is refused.
- No migration between SQLite and PostgreSQL.
- Published releases (`data_dir/updates`) are not replicated: republish after a restart, or let
  clients update from the public releases.
