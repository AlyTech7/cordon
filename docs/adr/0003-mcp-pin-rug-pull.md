# ADR 0003: MCP pin and rug-pull detection

## Status

Accepted

## Context

MCP servers can change a tool description after the agent has already trusted it. A later description can carry hidden instructions or a new exfiltration target. First-seen approval without a digest cannot detect that swap.

## Decision

On `tools/list`, Cordon canonicalizes each tool's name, description, and input schema, stores a SHA-256 digest, and records a pin. Poison markers block the list. A later list whose digest differs from the pin is a rug-pull and is blocked until an operator re-approves. Calls to tools in `POISONING_BLOCKED`, `RUG_PULL_DETECTED`, or `REVOKED` fail closed.

## Consequences

- Benign description edits require explicit re-approval.
- Pin state must be shared across gateway replicas in production (Redis).
- Evaluation uses the mock `/admin/mcp/rug-pull` and `/admin/mcp/poison` switches. Those admin routes stay off production ingress.
