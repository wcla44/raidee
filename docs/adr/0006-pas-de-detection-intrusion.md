# 0006 — No in-house intrusion detection

- **Status**: accepted
- **Date**: 2026-12-16

## Context
Raidlets could be proactive.

## Decision
Proactivity **for outages**: pre-diagnosis triggered by the existing alerting, and findings
from deterministic rules. **No intrusion detection**: we consume existing signals
(Falco, auditd, Wazuh) to enrich triage, read-only, and route to the SOC's humans.
No automatic action on a security signal.

## Alternatives considered
In-house IDS: it is a whole discipline in its own right, approximate detection gives false
assurance, and during an intrusion the data (logs, process names) is adversarial, which
exposes the agent to prompt injection at the worst moment.
