# ADR 0004: Fail-closed signed policy

## Status

Accepted

## Context

A firewall that forwards traffic when inspection crashes, or that loads an unsigned policy from disk, can be bypassed by corrupting the policy file or inducing an exception.

## Decision

The gateway loads a YAML policy bundle validated by a strict schema. Production requires an Ed25519 signature over the canonical bundle. `CORDON_FAIL_MODE=closed` is the default: inspection errors return 503 and do not reach the model. Enforcement mode `enforce` applies BLOCK decisions; `shadow` records WOULD_BLOCK without dropping traffic.

## Consequences

- Local development may set `CORDON_ALLOW_UNSIGNED_POLICY=true`.
- Operators rotate policy by signing a new bundle and rolling the gateway.
- Shadow mode is for measurement, not for production exposure.
