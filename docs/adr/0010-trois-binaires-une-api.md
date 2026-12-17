# 0010 — Three binaries, a single API

- **Status**: accepted
- **Date**: 2026-12-16

## Context
Three audiences: the human operator (and CI), the central point, and the production zones. AI agents
use MCP.

## Decision
- Three binaries, `raidee` (client), `raidee-server` and `raidlet`, with a common foundation
  `raidee-cli-kit` (global options, colors, outputs, exit codes, completion).
- **A single API** on the server. `/api/v1` (JSON REST, SSE for streams) and `/mcp` are two
  facades over the same functions: same rights, same policy, same audit.
- The CLI talks **only to the server**, never to a raidlet (checked by `check-layering.sh`).
- Local administration goes through a **Unix socket**, with no network admin port.

## Alternatives considered
- **Single multi-role binary**: it would put server code and client code on the production
  machines, which widens the attack surface.
- **CLI that talks directly to the raidlets**: two audit and policy paths, and network access
  to the zones from workstations.

## Consequences
The production binary (`raidlet`) stays minimal. Every CLI feature also exists for AI
agents, and vice versa.
