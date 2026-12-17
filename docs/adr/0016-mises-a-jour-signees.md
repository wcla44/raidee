# 0016 — Updates: signed releases, distributed by the server, applied by a human

- **Status**: accepted
- **Date**: 2026-12-16

## Context

A raidee fleet consists of a server, raidlets on hosts (some of them behind a bastion),
in-cluster raidlets, `raidee-executor` instances and CLIs. We need to know what is out of date
("check for updates") and to update without hand-copying binaries. But an update
replaces a privileged binary: the raidlet reads the whole host, `raidee-executor` is root. An update
channel is therefore the best possible backdoor, and it must not become one.

## Decision

1. **Release key**, Ed25519, DISTINCT from the server's signing key, held outside of
   production (the developer's workstation, later CI). `raidee release keygen`. Its public key is
   pinned everywhere: `server.toml` (`[server] release_key`), `raidlet.toml`
   (`[raidlet] release_key`), CLI context (`raidee login --release-key`). The server does not
   hold it and therefore cannot forge a release.
2. **Release** = binaries + signed `manifest.json` (version, sha256 and size of each binary),
   domain prefix `raidee-release-v1`. `raidee release build` refuses a binary that does not report
   the release's version.
3. **Distribution by the server**: `raidee release publish` (admin) uploads the binaries then the
   manifest. The server accepts it only if it is signed by the configured key, complete, intact,
   and not older than the published release. It then serves `/updates/*` without authentication:
   the content is signed and each client verifies it itself. Raidlets behind a bastion need
   nothing beyond their link to the server.
4. **Check for updates**: `GET /api/v1/updates` and `raidee upgrade --check` report the available
   version, the server's version, each raidlet's version (announced in its `Hello`) and the
   command to run (exit code 10 if something is out of date). `raidlet upgrade --check` and
   `raidee server upgrade --check` do the same locally.
5. **Application, by a human**: `sudo raidlet upgrade` (also updates `raidee-executor`
   if installed, the executor before the raidlet), `sudo raidee server upgrade`, `raidee upgrade`
   (the CLI itself). Each one re-verifies signature, version (strictly newer), sha256 and
   size, runs the new binary (`--version` must report the signed version), then swaps it
   atomically (`rename`), keeping the old one as `.previous`. In-cluster raidlets are updated
   through Helm (new image); `--check` shows the command.
6. **No automatic updates** by the daemons: the raidlet does not overwrite itself (it never writes
   anything, I1). An update can go through the inbox (ADR 0015): an agent PROPOSES
   `raidlet upgrade --yes`, a human approves.

## Alternatives considered

- **Signing with the server's key**: a compromised server could then install any
  binary on the whole fleet, and its read-only missions would turn into code execution.
- **Daemon self-update**: the daemon would need to be able to write its own binary and restart
  its own unit, which breaks systemd hardening (`ProtectSystem=strict`) and invariant I1.
- **External artifact repository polled by each raidlet**: it would require an additional
  network egress from each zone, which is impossible behind a flow-breaking bastion.
  CI will be able to publish to the server with the same API.

## Consequences

- The release key is a critical secret: whoever holds it can get a binary installed by a
  human running `upgrade`. It stays outside of production; a rotation goes through a new
  pinned key (reinstalling the configs).
- No rollback through the channel (strictly increasing versions). Rollback is
  manual: `<binary>.previous`.
- `tests/redteam/upgrade.sh`: 18 cases, including 7 attacks (modified manifest, binary swapped at
  publication and on the server side, compromised server serving a fake manifest, missing pinned
  key, rollback to an older version).
