# 0015 — Proposal inbox, `native` ring, groups and apply policies

- **Status**: accepted; point 6 amended by [ADR 0021](0021-groupes-et-inventaire-declaratif.md)
- **Date**: 2026-12-16
- **Amends**: invariant I9 (see "Consequences")

## Context

raidee diagnoses without side effects. Once the cause is found, the agent can only *describe* the
fix; a human must retype it elsewhere (ssh, sudo), outside the audit, by hand-copying a
script that is no longer the one that was reviewed. We want the agent to **propose** a write action
(root), have it land in an **inbox**, have a human **approve or reject** it (CLI or web
UI), and have the agent wait for the result. Depending on the environment, we also want to be able to let
the agent apply it itself ("danger", for a test bench or a disposable environment), or forbid
any write. Hence **raidlet groups** (environments: prod, staging, dev…) carrying an
**apply policy**.

## Decision

1. **Proposal** (`POST /api/v1/proposals`, MCP tool `propose`, `raidee inbox propose`): target,
   EXACT script, reason, risk, rollback. The script is frozen; its SHA-256 is what gets
   approved. It expires (24 h by default) if nobody decides.
2. **Apply policy** per scope, resolved `raidlet:<name>` > `group:<group>` > default:
   - `off`: no write (proposal refused, approval refused even if already pending);
   - `human` (**default**): a human with the `approver` or `admin` role, **other than the proposer**,
     approves (four eyes);
   - `danger`: the proposal is applied as soon as it is created, decided by `policy:danger`; it
     stays in the inbox and the audit. Settable by an admin only, audited, flagged everywhere (CLI,
     UI, `targets` as seen by the agent).
   An unreadable value in the database counts as `off`. User names cannot contain `:`
   (a human cannot impersonate `policy:danger`).
3. **Native mission**: on approval, the server issues a `ring = native` mission carrying a
   proof `Approval {proposal, proposed_by, approved_by, script_sha256, approved_at}`, covered
   by its signature. Atomic state transitions (`pending → approved → running → done|failed`):
   only one decision wins, only one execution. The mission goes to the raidlet that carried the
   target at proposal time, otherwise it fails.
4. **Local ceiling**: a target accepts the native ring only if its configuration lists it
   (`rings = ["sandbox", "native"]`) AND if `[raidlet] native_socket` is set. The server cannot
   enable it remotely. The Kubernetes chart never enables it.
5. **Privilege separation**: the raidlet stays unprivileged and WITHOUT writes; it verifies
   (`raidee_trust::check_approval`) then forwards over a Unix socket to **`raidee-executor`**, a separate crate and
   service (root), which **re-verifies everything** itself (signature with the pinned key,
   recipient, local ceiling, approval, script ↔ hash, time window) and keeps a
   **persistent registry of executed proposals** (never twice, even after a restart),
   plus its own chained audit. Execution via `/bin/sh -c`, minimal environment, process
   group killed on timeout (300 s max). The raidlet redacts, audits and signs the result.
6. **Groups**: each raidlet belongs to a group (`default` at enrollment), set by an
   admin (`raidee raidlet group <r> <g>`).

## Alternatives considered

- **Writes in the raidlet**: would violate I1 and the rule "no writes in the raidlet";
  a compromised raidlet would become root. The raidlet only forwards.
- **Executing via `sudo` from the raidlet**: permissive sudoers = root for the raidlet; restrictive
  sudoers = a command list that does not cover real fixes.
- **Approval not bound to the script**: a script swapped after review would get through. The hash is
  bound to the signed proof and re-verified twice.
- **Per-target policy** rather than per raidlet/group: too fine-grained for humans; the raidlet
  scope covers the need, the group carries the environment.

## Consequences

- **I9 amended**: "The `native` ring requires a per-mission approval, bound to the exact script:
  human (four eyes) by default; by the `danger` policy only if an admin has set it
  for this raidlet or its group; never if the policy is `off` or if the target has not
  enabled it locally."
- **Accepted limitation**: the approval proof is attested by the server. A compromised server
  can therefore have anything executed on the targets that have enabled the native ring. Next
  step: signing of the approval by the human themselves (personal key, WebAuthn),
  verified by `raidee-executor` against a local list of approvers.
- `danger` removes the last human from the loop: reserve it for disposable environments. The
  CLI and the UI display it in red; the agent sees it in `targets`.
- New binary to deploy (`raidee-executor`) where fixes are wanted; nowhere else.
