# ADR 0002: Reversible tokenization vault

## Status

Accepted

## Context

Blocking every PII field makes ordinary business prompts unusable. Irreversible redaction protects the model provider but prevents the calling application from completing a payment or invoice flow.

## Decision

PII and PCI findings are replaced with vault tokens (`CORDON:PII:…` / `CORDON:PCI:…`). Plaintext is stored encrypted with AES-256-GCM under a session-scoped key derivation. Rehydration requires an explicit authorized request header and never happens on the default response path.

Secrets remain `BLOCK` by default. They are not tokenized into a recoverable store on the hot path.

## Consequences

- Upstream models see tokens instead of raw IBANs, PANs, or national IDs.
- A stolen vault key plus token store is equivalent to plaintext recovery. Keys stay out of source control.
- Multi-replica gateways need Redis for the token store.
