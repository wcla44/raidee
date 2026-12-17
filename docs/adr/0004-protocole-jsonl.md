# 0004 — JSON Lines protocol, transport-independent

- **Status**: accepted
- **Date**: 2026-12-16

## Context
Some production zones sit behind a bastion with a protocol break. The only path is
then a recorded session.

## Decision
JSON messages, one per line, over any stream: stdio of an SSH or bastion session, or
outbound TCP/TLS from the raidlet. The raidlet sends `Hello` first; the protocol is versioned.

## Consequences
Bastion recordings remain readable by an auditor. Large volumes (whole
files) remain capped and are read in chunks.
