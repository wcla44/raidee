# 0028 — Hybrid post-quantum key exchange on every raidee link

- **Status**: accepted
- **Date**: 2026-12-18

## Context
Everything raidee carries is worth recording today and decrypting later: bearer tokens, mission
scripts and outputs, the server's replicated database never travels in clear but its S3 traffic
and every API call do. A key exchange broken by a future quantum computer exposes all recorded
sessions ("harvest now, decrypt later"); signatures, by contrast, only need to resist forgery at
the time they are checked.

French guidance (ANSSI, cyber.gouv.fr: TLS 1.3 post-quantum transition fact sheet, guide
PG-083 of 2026-03-20, and its December 2026 opinion on AI and cryptography) asks for **hybrid**
mechanisms (a proven classical one combined with a standardised post-quantum one, never ML-KEM
alone), parameter sets at the **highest security level**, and sensitive systems migrated by the end
of 2030. NIST FIPS 203 (ML-KEM) is final.

rustls 0.23 deprecates its *ring* provider precisely because it has no post-quantum key
exchange; its aws-lc-rs provider offers `X25519MLKEM768`, `SECP256R1MLKEM768` and
`SECP384R1MLKEM1024`.

## Decision
The TLS provider becomes aws-lc-rs (`raidee_trust::tls`), with two profiles:

- **`provider()` — links between raidee components** (raidlet → server, CLI → server when
  pinned, the server's TLS listener): TLS 1.3 only, AES-256-GCM or ChaCha20-Poly1305, and
  **hybrid key exchange only**: `SECP384R1MLKEM1024` (P-384 + ML-KEM-1024, the highest level,
  what our own components negotiate) then `X25519MLKEM768` (what browsers speak, for the web UI
  reached directly). A classical-only peer is refused, in both directions: no downgrade.
- **`provider_external()` — third-party services** (S3, PostgreSQL, Prometheus/Mimir, Loki,
  Graylog, Kubernetes API, TLS probes, and the CLI through an ingress with `--ca`): the same
  hybrid groups offered first, classical X25519 / P-384 / P-256 accepted as a fallback, because
  these services are not ours to upgrade.

### Upgrading a fleet
Raidlets and CLIs before this ADR speak classical key exchange only, and raidlets after ADR 0027
require missions bound to their session, which older servers do not send. Order:

1. upgrade the server with `[server] allow_classical_tls = true` (transition only: the listener
   accepts the classical groups too, and says so at startup); old raidlets keep working;
2. upgrade raidlets and CLIs;
3. remove `allow_classical_tls`.

## Alternatives considered
- **Stay on ring** (X25519 only): deprecated upstream, and contrary to the guidance.
- **Hybrid offered but classical accepted everywhere**: an active attacker in the middle could
  strip the hybrid groups; between our own components, which all speak it, there is no reason to
  accept less.
- **ML-KEM alone**: refused by the guidance (not hybrid).
- **`X25519MLKEM768` first**: more widely deployed, but below the highest level asked for and
  with a 255-bit classical half; kept second, for browsers.

## Consequences
- aws-lc (C, FIPS-validated upstream) is compiled into every binary, statically with musl; *ring*
  stays only for certificate generation (rcgen).
- Tests: in-memory handshakes (`raidee_trust::tls::tests`: negotiated group, classical client
  refused, classical server refused, browser profile, third-party fallback) and
  `tests/redteam/tls.sh` (a real classical client refused, a real `X25519MLKEM768` client
  accepted).
- An ingress in front of the server terminates TLS: the client ↔ ingress hop is post-quantum
  only if the ingress offers a hybrid group (OpenSSL ≥ 3.5, recent nginx/HAProxy); the CLI warns
  nothing about it. Raidlets never go through the ingress (ADR 0025).
- **Not covered: signatures.** Missions, results, authentication proofs, enrollment tokens and
  release manifests are still Ed25519; TLS certificates are classical. They are not exposed to
  "harvest now": a forgery needs a quantum computer at the time of the check. Their migration to
  hybrid signatures (Ed25519 + ML-DSA-87, valid only if both verify, as guide PG-083 describes)
  changes key formats, enrollment tokens and the protocol: it is a separate decision, due before
  the 2030 horizon.
