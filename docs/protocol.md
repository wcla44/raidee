# Protocol

JSON Lines in both directions ([ADR 0004](adr/0004-protocole-jsonl.md)). The reference types are
in `crates/raidee-proto`; this document gives their shape.

## Sequence

```
raidlet → {"type":"hello","protocol":1,"raidlet":"zone-x","version":"0.1.0","targets":[…],"degraded":[]}
server     → {"type":"mission","id":"m-7f3a","raidlet":"zone-x","target":"pg-billing",
             "script":"sql 'select state,count(*) from pg_stat_activity group by 1' | sort",
             "ring":"sandbox","limits":{"timeout_s":30,"max_output_bytes":65536},
             "issued_at":1797400000,"expires_at":1797400060,"nonce":"…",
             "on_behalf_of":"alice→claude","signature":"…"}
raidlet → {"type":"result","id":"m-7f3a","exit":0,"stdout":"active 12\nidle 40\n","stderr":"",
             "truncated":false,"redactions":0,"duration_ms":84,"audit_hash":"…"}
```

## Raidlet checks before execution (I4, I7)

1. valid signature (server key pinned in the configuration);
2. `raidlet` = itself; `target` known;
3. `issued_at ≤ now < expires_at`, with a configured maximum lifetime;
4. `nonce` never seen before (cached for the maximum lifetime);
5. ring allowed by the target's local policy; `native` requires a proof of approval;
6. protection self-test green.

A rejection produces `{"type":"error","id":…,"code":"expired|replayed|bad_signature|unknown_target|ring_denied|degraded",…}`.

## Reserved exit codes

`124`: timeout. `125`: rejected by the raidlet.
