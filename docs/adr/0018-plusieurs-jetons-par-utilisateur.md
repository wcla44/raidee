# 0018 — Several access tokens per user, managed by the user

- **Status**: accepted
- **Date**: 2026-12-17

## Context
Each user had exactly one token (`users.token_hash`). Only the local administrator on the server
host could replace it (`raidee server admin user-token`), which revoked it everywhere at once. A
user could not use separate tokens per machine (laptop, CI, an AI agent's MCP bridge), could not
renew a token they suspect leaked, and losing a token required shell access to the server.

## Decision
- Tokens live in their own table `user_tokens (id, user, label, token_hash, created)`; a user has
  1 to 16 tokens. Only the SHA-256 of a token is stored; its value is shown once, at creation.
  Each token has a public id (`tk-` + 12 hex digits) and a label (`a-z A-Z 0-9 - _ .`, ≤ 64).
- Any authenticated user manages **their own** tokens, whatever their role:
  `GET /api/v1/me/tokens`, `POST /api/v1/me/tokens` (create), `POST /api/v1/me/tokens/rotate`
  (replace the token used for the call, atomically), `POST /api/v1/me/tokens/{id}/revoke`.
  CLI: `raidee token ls | create | rotate | revoke`. `rotate` stores the new token in the context.
- Every store query is filtered by the authenticated principal, never by a name from the request.
- Local administration: `raidee server admin user-token <name>` now issues an **additional**
  token (`--replace` revokes all the others, for a compromised account); `admin user-tokens` lists.
- Creation, rotation and revocation are audited with ids and labels, never token values.
- Existing databases are migrated on open, in one transaction: each `users.token_hash` becomes the
  token labelled `initial`, then the column is dropped. Existing tokens keep working.

## Alternatives considered
- **Admin-only token management**: keeps the server-shell dependency for a lost or leaked token.
- **Unlimited tokens**: a stolen token could mint many others to survive its own revocation;
  the cap bounds that (the owner still sees and revokes them with `raidee token ls`).
- **Expiring tokens**: useful, deferred; it needs a renewal story for unattended agents.

## Consequences
- A leaked token can create up to 15 others before it is revoked: revoking a compromised account
  means `admin user-token <name> --replace` (or revoking each listed id), not just one token.
- `Principal` carries the id of the presented token (rotation acts on it).
- Attack cases: `crates/raidee-server/src/store.rs` (tests) and `tests/redteam/tokens.sh`.
