# 0029 — Hybrid post-quantum signatures (Ed25519 + ML-DSA-87)

- **Status**: accepted
- **Date**: 2026-12-18

## Context
ADR 0028 made every key exchange hybrid. Signatures were left in Ed25519: missions (server),
results and authentication proofs (raidlets), the server-key announcement, release manifests.
They are not exposed to "harvest now, decrypt later", but a signature key that lives for years
(the server's, a release key pinned in every raidlet) must resist forgery for as long as it is
trusted. French guidance (ANSSI, guide PG-083) accepts ML-DSA only hybridised, and describes
hybridisation **by concatenation**: the hybrid signature is valid only if both signatures are;
parameter sets at the highest level; migration of sensitive systems by the end of 2030. ML-DSA is
FIPS 204; aws-lc (already linked for TLS, ADR 0028) implements it.

## Decision
Every raidee signing key becomes **Ed25519 + ML-DSA-87**:

- encodings: `hy1:<base64(ed25519 secret ‖ ML-DSA seed)>` (secret, 64 bytes),
  `hy1:<base64(ed25519 ‖ ML-DSA-87 public key)>` (2 624 bytes),
  `hy1:<base64(ed25519 sig ‖ ML-DSA-87 sig)>` (4 691 bytes); without the prefix, the historical
  Ed25519 encodings;
- both halves sign the same domain-separated bytes; **both must verify**;
- a **hybrid pin refuses an Ed25519-only signature** (no downgrade); a historical (Ed25519) pin
  checks the Ed25519 half — exactly its former protection, no more, no less;
- the ML-DSA half is drawn at random, independently: deriving it from the Ed25519 key would hand
  it to whoever breaks Ed25519;
- new keys (`server init`, raidlet enrollment, `release keygen`) are hybrid.

### Migrating a fleet without re-enrolling
An existing Ed25519 key is **completed**, not replaced: same Ed25519 half (existing pins still
recognise it), plus a fresh ML-DSA half, written atomically (0600 temporary file, fsync,
rename) **before** it is used. If the file cannot be written (read-only Secret), the component
keeps running in Ed25519 and says so.

- **Server key**: completed at startup. Raidlets speaking protocol 3 receive, right after
  `Hello` and before any mission, `ServerKey { key, proof }`; a raidlet that pins only the
  Ed25519 half adopts the hybrid key if it carries the same Ed25519 identity and the proof (both
  halves, bound to the raidlet's name and session) verifies. The adopted pin is kept in
  `<state_dir>/server_signing_key`; the privileged executor reads it too. From then on, missions
  signed with Ed25519 only are refused.
- **Raidlet key**: completed at startup. The server, which has the Ed25519 key on record, accepts
  the hybrid version when the authentication proof verifies with both halves of the presented key
  and the Ed25519 halves match; it records the new key (`raidlet.key_upgraded` in the audit). A
  key on record that is already hybrid never goes back: another ML-DSA half, or Ed25519 alone,
  is refused.
- **Raidlets before protocol 3** cannot read hybrid signatures: the server signs their missions
  with the Ed25519 half only, and announces nothing to them.
- **Release key**: `raidee release keygen` creates hybrid keys; a pinned historical release key
  keeps checking the Ed25519 half. Replace the release key, then re-pin it, to benefit.

Order, with ADR 0027 and 0028: server first, with `allow_classical_tls = true`; then raidlets
and CLIs; then remove `allow_classical_tls`. `tests/redteam/pq.sh` replays it from the published
v0.4.0 binaries.

PostgreSQL: migration `v0005` lifts the 256-character bound on `raidlet_enrollments.pubkey`.
`raidee raidlet ls` shows each raidlet's key type (`hybrid` / `ed25519`), never the key.

## Alternatives considered
- **ML-DSA alone**: refused by the guidance (not hybrid).
- **ML-DSA-65**: smaller (3 309-byte signatures) but below the highest level asked for.
- **SLH-DSA** (hash-based, acceptable alone per the guidance): 30–50 KB signatures on every
  mission and result.
- **Re-enrol every raidlet** with new keys: an operation on every host; the in-band completion
  keeps identities and audit continuity.
- **Derive the ML-DSA half from the Ed25519 key**: no file to rewrite, but breaking Ed25519 would
  then break both halves.

## Consequences
- Each mission and result carries ~6.3 KB of signature (base64); join tokens grow to ~4.7 KB
  (the hybrid server key); negligible next to outputs.
- TLS certificates (self-signed, pinned by fingerprint) stay ECDSA: forging the handshake
  signature needs a quantum computer **during** the connection, and missions, results and
  authentication proofs are hybrid-signed anyway. To revisit when rustls supports ML-DSA
  certificates.
- `aws-lc-rs` becomes a direct dependency of `raidee-trust`.
