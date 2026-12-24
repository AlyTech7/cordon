# ADR 0001: Inline gateway inspection

## Status

Accepted

## Context

Agent traffic fans out to LLM APIs and MCP servers. A sidecar or async scanner can observe requests after the model or tool has already acted. Secret leakage, SSRF, and rug-pulls are irreversible once the upstream call completes.

## Decision

Cordon enforces policy inline in a reverse proxy. Ingress is inspected before the upstream request. Model tool calls and MCP `tools/call` arguments are inspected before execution. Tool results and model egress are inspected before they return to the agent. Streaming uses an overlapping sliding window so secrets split across chunks still abort the stream.

## Consequences

- Added latency is the inspection path, measured locally at p95 10.171 ms on the sequential suite and p95 47.419 ms under concurrency 8.
- Fail-closed mode returns 403/429 instead of forwarding when inspection throws.
- Horizontal scale requires shared Redis for rate limits, budgets, vault tokens, taint, and MCP pins.
