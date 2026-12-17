# 0001 — The environment is the policy, not a command classifier

- **Status**: accepted
- **Date**: 2026-12-16

## Context
We need to let an agent diagnose production without side effects. Classifying shell commands
(lists, verb tables, model) fails: `sh -c`, variables, `xargs`, `env`, encodings. Earlier
classifier-based attempts missed `mkfs`, `dd` and `push --force`, or never left observation mode;
verb tables break on `env` and `xargs`.

## Decision
Safety comes from the **execution environment**: a sandbox where only read capabilities
exist. We never parse the agent's script. A classifier is used in only two
places: on **structured protocol messages** (HTTP method, Redis flags),
deterministically and fail-closed, and for **ergonomics** (warning the human earlier), never as a barrier.

## Alternatives considered
- List of allowed commands: can be bypassed, and too poor for diagnostics.
- LLM judge as a guard: unreliable, and vulnerable to prompt injection through logs.

## Consequences
The capabilities have to be built and reviewed. Diagnostics are limited to what they expose,
hence the `native` ring as an escape hatch.
