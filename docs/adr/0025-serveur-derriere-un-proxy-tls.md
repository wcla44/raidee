# 0025 — Server behind a TLS-terminating proxy: CA trust for clients, plain listener, raidlet URL

- **Status**: accepted
- **Date**: 2026-12-18

## Context

The server has a single TLS listener with a self-signed certificate. Clients (`raidee login
--fingerprint`) and raidlets (fingerprint carried by the join token) **pin** that certificate.

On a Kubernetes platform, the server is typically published through an **ingress** that
terminates TLS with a certificate signed by a known authority (public or corporate). There the
client sees the ingress certificate, not the server's: pinning the server's fingerprint is
impossible, and pinning the ingress' wildcard certificate would break at each renewal. Meanwhile
the raidlets run inside the cluster and can reach the server directly.

Raidlet authentication is a signed challenge **bound to the server's certificate fingerprint**
(it prevents relaying a raidlet's proof to another server). It cannot cross a TLS-terminating
proxy, and must not.

## Decision

1. **Clients may trust a CA instead of a pin**: `raidee login <url> --ca system|<file.pem>`,
   exclusive with `--fingerprint` (exactly one is required). The context stores `ca`; a context
   with neither anchor is refused (never "accept everything"). An empty system store or a PEM
   file without a usable certificate is an error. Hostname verification is the standard one.
2. **`https://` only** for the CLI, in both modes: a bearer token never travels in clear.
3. **Optional plain HTTP listener** on the server: `[server] listen_http = "…"`, for the proxy
   only. It serves the API, MCP, the web UI and update files, **never `/raidlet`**.
4. **Raidlet URL**: `[server] raidlet_url` (default: `url`) is what join tokens carry, so that
   in-cluster raidlets reach the TLS listener directly (pinned), while `url` is the public one.
5. Raidlets keep pinning only. The executor and the update flow are unchanged (release
   artifacts are signed, ADR 0016).

## Alternatives considered

- **TLS passthrough at the ingress**: keeps pinning end to end, but is often not offered by
  managed ingresses, and the certificate seen by browsers would be self-signed.
- **Proxy re-encrypting to the server with the self-signed certificate**: possible with
  `listen` alone when the proxy can trust a given certificate; `listen_http` is for proxies that
  cannot. Both are allowed.
- **Pinning the ingress certificate**: breaks at every renewal, and wildcard certificates are
  shared with other services.
- **Raidlets through the proxy with CA trust**: would require loosening the channel binding of
  raidlet authentication. Rejected.

## Consequences

- With `listen_http`, the bearer tokens of API calls cross the network between the proxy and the
  server in clear: restrict that listener to the proxy (network policy, loopback, pod network).
  The raidlet channel is not concerned.
- The trust of CA-mode clients is the trust of the CA: a corporate CA that can issue for the
  server's name can impersonate it. Prefer pinning where it is possible.
- `tests/redteam/tls.sh` covers both modes and the attack cases (foreign CA, empty store,
  missing anchor, `http://`, `/raidlet` on the plain listener).
