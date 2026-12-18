# 0021 — First-class groups, declarative inventory, group-bound join tokens

- **Status**: accepted
- **Date**: 2026-12-18
- **Amends**: [ADR 0015](0015-inbox-anneau-native.md), point 6 ("Groups")

## Context

ADR 0015 introduced raidlet groups (environments) carrying an apply policy (`off` / `human` /
`danger`), overridable per raidlet. In practice a group was only a column of the `raidlets`
table:

- a group did not exist before its first member: it could not be created, listed, described or
  given a policy ahead of time, and a typo (`group:pord`) silently created a policy nobody used;
- a raidlet always enrolled into `default`, and **re-enrolling reset it to `default`**: a
  production raidlet whose key was rotated lost its group and therefore its policy;
- nothing could be described "as code": an environment was the sum of manual commands, with
  no file to review, version or compare with reality.

We want to describe an environment (groups, their policy, which raidlet goes where) in a file,
apply it, see the drift, and still edit it by hand from the CLI or the web UI. A raidlet that
joins must land in the right group, or in a default pool if nothing says otherwise.

## Decision

1. **Groups are first-class** (`groups` table): name, description, author. `default` always
   exists and cannot be deleted. A group is deleted only when empty (also enforced by a foreign
   key), together with its policy. A policy can be set only on an existing group.
2. **Placement** (`placements` table, `raidlet → group`) is separate from enrollment: a raidlet
   can be placed **before** it enrolls, and keeps its group across re-enrollments. No placement
   means `default`. The policy resolution of ADR 0015 is unchanged
   (`raidlet:<r>` > `group:<g>` > `human`; unreadable value = `off`).
3. **Group-bound join tokens**: `raidee join-token create <name> --group <g>`. The group is
   stored **server-side** with the token hash, never trusted from the raidlet. On enrollment,
   in **one transaction**: the group is the token's, else the declared placement, else
   `default`. If the token and the declared placement disagree, or if the group was deleted
   since the token was issued, enrollment is **refused** and nothing is consumed or written
   (fail-closed: we do not guess which write policy applies). Token creation already refuses an
   unknown group or a conflict with the declared placement.
4. **Declarative inventory** (TOML on the CLI side, JSON on the API):

   ```toml
   [groups.prod]
   description = "Production"
   apply = "human"            # off | human | danger; absent: human

   [raidlets.web1]
   group = "prod"             # absent: default
   apply = "off"              # override; absent: inherit the group
   ```

   `raidee inventory export` prints the current state; `diff -f` shows the plan (exit code 10
   on drift, for CI); `apply -f` applies it. `--prune` makes the file describe **everything**:
   undeclared groups (except `default`) are deleted, undeclared raidlets go back to `default`
   without override. Apply is **all or nothing**: validation precedes any write, everything
   (audit included) is one transaction, unknown fields and unknown modes are refused (a typo
   such as `aply = "off"` must not silently mean "inherit").
5. **Manual editing stays**: `raidee group ls|create|set|rm`, `raidee raidlet group`,
   `raidee policy set`, and the web UI's groups panel, on the same API.
6. **Rights**: everything that writes (groups, placements, policies, inventory, join tokens) is
   `admin`, as `PUT /api/v1/policies` already was; reading is `viewer`. Every change is audited
   (`group.created|updated|deleted`, `raidlet.group`, `inventory.applied` with the list of
   changes and the SHA-256 of the applied inventory, `raidlet.enrolled` with its group).

## Alternatives considered

- **The raidlet declares its own group** (in `raidlet.toml`): a compromised or misconfigured
  host could put itself into a `danger` group. The group is decided by an admin (token,
  placement or inventory), never by the raidlet.
- **Inventory file read by the server at startup** (`server.toml` → `inventory.toml`): the server
  would have two sources of truth (file and database), and manual edits from the UI would either
  be forbidden or lost at the next restart. Pushing the file through the API keeps one source of
  truth, the same rights and the same audit, and works from a CI job with a dedicated token
  (ADR 0018).
- **Placement by name pattern** (`members = ["web-*"]`): convenient, but a new host whose name
  matches a pattern would silently land in a group whose policy may be `danger`. Explicit
  placement or an explicit token group is required.
- **Renaming `danger` to `auto`**: `danger` is deliberately alarming (ADR 0015); kept.

## Consequences

- Existing databases are migrated in one transaction: groups are created from the old column
  and from `group:` policies, non-`default` memberships become placements, the column is dropped.
- Re-enrolling a raidlet no longer resets its group (bug fixed).
- A refused enrollment (bad secret, conflict) is not audited, as for unknown tokens (ADR 0019):
  anyone could fill the audit with throwaway keys. The raidlet gets the reason.
- An inventory applied by a CI job needs an `admin` token: give the CI its own user and token,
  revocable on its own.
- To watch: `--prune` is powerful; `diff --prune` first.
