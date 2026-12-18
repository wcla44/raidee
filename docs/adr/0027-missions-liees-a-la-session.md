# 0027 — Missions bound to the raidlet's session

- **Status**: accepted
- **Date**: 2026-12-18

## Context
A raidlet refuses a mission whose nonce it has already seen (I4). That cache lives in memory: after
a raidlet restart it is empty, and a captured mission (signed by the server, still within its
validity window, up to `max_mission_ttl_s`) could be executed a second time. Injecting it requires
the server's channel (TLS pinned on both sides), so the attacker is the server or holds its TLS
key; still, the property "a signed mission runs at most once" should not depend on the raidlet
never restarting.

## Decision
Every mission carries `session`: the nonce of the authentication challenge of the connection it
is sent on (random, 32 bytes, chosen by the server for each connection). It is covered by the
server's signature. The raidlet accepts a mission only if `session` equals the challenge of its
current connection (`wrong_session` otherwise). A mission is therefore valid on one connection
only: neither after a reconnection nor after a restart, and the nonce cache only has to cover the
life of a connection, which it does.

Protocol version 2. The server adds `session` only for raidlets that announce protocol ≥ 2 in
`Hello` (a v1 raidlet would drop the unknown field and see a broken signature); a v1 raidlet keeps
the previous protection. A v2 raidlet requires the field: **upgrade the server before the
raidlets**. If the raidlet reconnects between signing and sending, the server refuses to send
(`unreachable`) rather than send a mission bound to the old session.

## Alternatives considered
- **Persist the nonce cache on disk**: a write path in the raidlet (I1 spirit), a file to protect
  and compact, and still a window if the file is lost.
- **Refuse missions issued before the raidlet started**: depends on the clocks of two machines;
  a skew either refuses legitimate missions or reopens the window.

## Consequences
- No state to keep; replay across connections is impossible by construction.
- `raidee-executor` (the privileged executor) does not see the session: it receives native
  missions from the local raidlet only, after the raidlet's check, and keeps its own checks.
