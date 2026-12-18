# raidee-server web UI

`https://<raidee-server>:8443/`: the constellation of raidlets, live and explorable.

## What you see

- **The constellation**: raidee-server in the center, the raidlets in orbit, their targets fanned
  out (color and icon by kind: node, kubernetes, prometheus, alerting, loki, graylog). Green ring:
  connected; amber: degraded protections; dashed red: disconnected. Mouse wheel: zoom; drag: pan;
  ◎: recenter.
- **Live view**: each mission sends a particle traveling server → raidlet → target, then the
  result comes back (green: exit 0, amber: other code, red: denied). The "Activity" feed lists
  connections and missions; the header shows raidlets, targets, missions per minute, degraded.
- **Unfolding an activity entry** (click, Enter or Space) shows the whole event: who, target,
  raidlet, ring, mission or proposal id, exit code, duration, redactions, audit hash, and the
  script. The live stream carries scripts truncated to 200 characters (it is readable by every
  role, the audit log only by admins): a truncated script says so; the full one is in
  `raidee audit`. On a mission result, **Show output** loads the stored stdout/stderr (admins and
  the mission's author; each read is audited). The feed is reloaded from the audit log when the
  page opens (ADR 0019), so it does not start empty.
- **Language**: French or English (FR/EN switch in the top bar and on the login card). Default
  from the browser language, choice kept in the browser (`localStorage`).
- **The inspector**: click on a raidlet (version, enrollment, last connection, degraded
  protections, targets) or on a target (capabilities, discovered tools and their help).
- **The jack-in**: a console attached to a target (button, or double-click on the target). Quick
  actions are **derived from the tools the target announces** (a node offers `sysinfo`, `procs`,
  `units --failed`…; a cluster `k8s get pods -A`, `k8s events --warnings`…; a Graylog an error
  search). Tab completes tool names, ↑↓ browses the history.

## Security

- The page has **no privileges of its own**: it calls `/api/v1` with the user's token, like the
  CLI and MCP (same roles, same chained audit, same denials). The token stays in the tab
  (`sessionStorage`).
- **Mission outputs are hostile data** (production logs): they are inserted as text
  (`textContent`), never as HTML.
- **Strict CSP**: `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'`…,
  plus `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, `no-store`.
- **No dependencies**: hand-written HTML, CSS and JS, embedded in the binary
  (`crates/raidee-server/ui/`, `include_str!`).
- The `/api/v1/events` stream (SSE, authenticated) carries only **metadata** (who, which target,
  exit code, duration), never mission output.

## Current limitations

- Self-signed certificate: the browser warns about it. Eventually: a certificate from the internal
  CA (`raidee server init --tls files`, to be implemented) or a reverse proxy.
- No human approval (`native` ring) in the UI yet, nor incoming alerts.

## Inbox: approving write actions

The **⟁ Inbox** button (top right) shows the number of pending proposals. It pulses on every new
proposal, received live. A proposal shows the reason, the risk, the rollback and the **exact
script executed as root**, with its hash. Approving it takes **two clicks**: "Approuver…" arms the
button for 6 s, then "Confirmer : exécuter en root sur <cible>" confirms. The result (output, exit
code) is displayed as soon as execution finishes. Only the `approver` and `admin` roles see the
buttons, and nobody can approve their own proposal. The "Historique" tab keeps all decisions.

The inspector shows, for each raidlet and each target, its **group** (environment) and its
**writes** policy: human approval, `danger` in red, or none. See ADR 0015.

## Groups: environments and their write policy

The **▦ Groups** button (top right, next to the inbox) opens a drawer listing every group
(environment). `default` always exists: a raidlet that names no group when it enrolls lands there.
For each group the drawer shows its description, its **effective write policy** (`off`, `human`,
`danger`; marked "inherited" when the group has no explicit policy and takes the default,
`human`) and its members. Members placed in advance (by the inventory or by an admin) that have
not enrolled yet are shown dimmed and dashed, marked "declared": they will land in that group when
they enroll. Clicking an enrolled member selects it in the constellation. The drawer reloads when
it opens and on every group, placement, enrollment, inventory or policy event from the live feed.

Admins also get the controls (other roles see the same data read-only; the server checks the role
anyway):

- **create** a group: name (1-64 characters `[A-Za-z0-9._-]`), optional description, initial
  policy (or inherit the default);
- **edit the description** (a draft being typed is kept when the feed refreshes the drawer);
- **change the group policy** (inherit / off / human / danger);
- **delete** a group, in two clicks; the button is disabled for `default` and for a group that
  still has members (move them first).

In the **inspector**, a raidlet shows where its effective policy comes from (its own override, its
group, or the default). Admins can **move it to another group** and set or clear its **per-raidlet
override** (inherit the group / off / human / danger).

Any change that would make writes apply **without human approval** (`danger`) takes **two clicks**:
picking `danger` (or moving a raidlet without an override into a `danger` group, or clearing an
override under a `danger` group) arms a red "confirm" button for 6 s; letting it expire or
pressing "Cancel" changes nothing. API errors (unknown group, group not empty, invalid name…) are
shown in the drawer or in the inspector, as sent by the server.

The declarative inventory (`raidee inventory export`, `diff -f`, `apply -f`; ADR 0021) is the "as code" way to
describe the same groups and placements; the UI does not edit it. Its application shows up in
the activity feed ("inventory applied: N change(s)").
