# Threat model (v0)

## Assets
- the state of the targets (prod): must not be modified;
- the data read (secrets, business data): must not leak out of the zone, nor to the LLM without redaction;
- the read-only credentials held by the raidlets;
- the integrity of the audit.

## Attackers and scenarios
| Attacker | Scenario | Countermeasure |
|---|---|---|
| **Manipulated agent** (prompt injection via logs, tickets or pages read) | the agent attempts a write, an exfiltration or a pivot | I1: no write exists; I5 redaction; `probe` destinations allow-listed; `native` ring approved by a human |
| **Clumsy agent** | heavy command (grep over GBs, infinite loop) | sandbox budgets, output caps, timeout, raidlet kernel profile |
| **Compromised server** | arbitrary missions to the raidlets | the raidlet verifies on its own (I4) and applies **its own** policy; `native` requires a proof of human approval signed by the approver, not by the server |
| **Hostile network or bastion** | replay, tampering, recording for later decryption | signature, expiry, nonce, session binding (ADR 0027); hybrid post-quantum TLS key exchange between components (ADR 0028) |
| **Compromised raidlet** | reads everything its capabilities allow | read-only credentials; raidlet in the kernel profile; minimal capabilities per target; server-side audit |
| **Buggy plugin** | bypasses a policy | I6 (lint + layers); capabilities enforce the policy, not the tool; later, WASM plugins |

## Out of scope (v0)
- compromise of the target's kernel (mitigated by the WASM sandbox for the `sandbox` ring);
- intrusion detection (ADR 0006);
- server availability.
