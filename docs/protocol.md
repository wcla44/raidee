# Protocol

JSON Lines in both directions ([ADR 0004](adr/0004-protocole-jsonl.md)). The reference types are
in `crates/raidee-proto`; this document gives their shape.

## Sequence

```
raidlet → {"type":"hello","protocol":2,"raidlet":"zone-x","version":"0.1.0","targets":[…],"degraded":[]}
server     → {"type":"mission","id":"m-7f3a","raidlet":"zone-x","target":"pg-billing",
             "script":"sql query 'select state,count(*) from pg_stat_activity group by 1' | sort",
             "ring":"sandbox","limits":{"timeout_s":30,"max_output_bytes":65536},
             "issued_at":1797400000,"expires_at":1797400060,"nonce":"…",
             "on_behalf_of":"alice→claude","session":"<challenge nonce>","signature":"…"}
raidlet → {"type":"result","id":"m-7f3a","exit":0,"stdout":"active 12\nidle 40\n","stderr":"",
             "truncated":false,"redactions":0,"duration_ms":84,"audit_hash":"…"}
```

Protocol 3 ([ADR 0029](adr/0029-signatures-hybrides-post-quantiques.md)): signatures are hybrid
(`hy1:` Ed25519 + ML-DSA-87, both must verify), and right after `Hello` the server sends
`{"type":"server_key","key":"hy1:…","proof":"hy1:…"}` before any mission; a raidlet that pins
only the Ed25519 half of the server key adopts it if the Ed25519 halves match and the proof
verifies.

## Raidlet checks before execution (I4, I7)

1. valid signature (server key pinned in the configuration);
2. `raidlet` = itself; `target` known;
3. `issued_at ≤ now < expires_at`, with a configured maximum lifetime;
4. `nonce` never seen before (cached for the maximum lifetime);
5. `session` equals the nonce of the authentication challenge of the current connection
   (protocol ≥ 2, [ADR 0027](adr/0027-missions-liees-a-la-session.md)): a mission is valid on one
   connection only, never after a reconnection or a restart;
6. ring allowed by the target's local policy; `native` requires a proof of approval;
7. protection self-test green.

A rejection produces `{"type":"error","id":…,"code":"expired|replayed|wrong_session|bad_signature|unknown_target|ring_denied|degraded",…}`.

## Reserved exit codes

`124`: timeout. `125`: rejected by the raidlet.
