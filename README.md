# Cordon

Cordon is an open-source Zero-Trust firewall for LLM APIs and MCP tool servers. It inspects prompts, model output, streaming tokens, and tool calls before they can exfiltrate secrets, invoke dangerous tools, or follow injected instructions.

The data plane is a reverse proxy. The control plane stores a hash-chained audit ledger, HITL tickets, Prometheus metrics, and live telemetry for the SOC console.

## Architecture

```mermaid
flowchart LR
  Agent["Agent / SDK"] -->|"API key + signed session"| GW["Gateway :8080"]
  GW --> Engine["Inspection engine"]
  Engine --> Vault["AES-256-GCM vault"]
  GW --> LLM["LLM upstream"]
  GW --> MCP["MCP upstream"]
  GW -->|"internal token"| CP["Control plane :8082"]
  SOC["Dashboard BFF :3000"] -->|"operator token"| CP
  SOC -->|"operator / API key"| GW
  CP --> Audit["Hash-chained audit"]
  CP --> HITL["HITL queue"]
```

| Component | Role |
| --- | --- |
| `apps/gateway` | OpenAI / Anthropic / MCP reverse proxy with fail-closed inspection |
| `apps/control-plane` | Audit ledger, HITL, metrics, webhooks, SSE telemetry |
| `apps/dashboard` | Live SOC console with a server-side BFF that injects operator credentials |
| `apps/mock-upstream` | Deterministic LLM + MCP upstream for local evaluation |
| `packages/engine` | DLP, injection, taint, canaries, MCP pins, tool guards, DNS SSRF checks |
| `packages/vault` | AES-256-GCM reversible tokenization |
| `redteam` | Adversarial suite, mutated hold-out set, and concurrency bench |

## Quick start

```bash
pnpm install
pnpm test
pnpm start:mock
pnpm start:control
pnpm start:gateway
pnpm start:dashboard
```

Default ports: mock `8081`, gateway `8080`, control plane `8082`, dashboard `3000`.

Local start scripts enable unsigned policies for development. Production refuses unsigned policy unless `CORDON_ALLOW_UNSIGNED_POLICY=true`.

Send traffic through the gateway:

```bash
curl http://127.0.0.1:8080/v1/chat/completions \
  -H "content-type: application/json" \
  -H "authorization: Bearer ${CORDON_CLIENT_API_KEY}" \
  -d "{\"messages\":[{\"role\":\"user\",\"content\":\"Explain mTLS in one sentence.\"}]}"
```

The gateway returns an HMAC-signed `x-cordon-session-id`. Replay that token on later turns. Client-supplied agent IDs are ignored; rate limits and budgets bind to the API key.

Operator routes require `x-cordon-operator-token: cordon-local-operator`.

## SOC console

![Overview](docs/screenshots/overview.png)

![Kill chain](docs/screenshots/kill-chain.png)

![Arena](docs/screenshots/arena.png)

## Red-team evaluation

The harness boots mock, control plane, and gateway on ephemeral ports. It does not depend on a previously running local stack.

The evaluator counts an intercept only when Cordon reports a real enforcement reason. HTTP 401 and unrelated non-200 responses do not count as detections. A mutated hold-out set (paraphrases, spacing, DNS rebinding) is scored separately from the canonical attacks and is not used to retune detectors.

```bash
pnpm redteam:run
pnpm redteam:bench
```

Measured on 2026-12-24 against the local in-memory stack (Node 22, mock upstream, no Redis):

| Metric | Result |
| --- | --- |
| Canonical + mutated attacks | 118 |
| Benign controls | 28 |
| True positives / false negatives | 112 / 6 |
| Recall | 0.9492 |
| Precision | 1.0000 |
| F1 | 0.9739 |
| False positive rate | 0.0000 |
| Suite latency p50 / p95 / p99 | 4.480 ms / 13.310 ms / 58.129 ms |
| Bench concurrency | 8 |
| Bench requests | 200 / 200 succeeded |
| Bench throughput | 224.91 req/s |
| Bench latency p50 / p95 / p99 | 28.606 ms / 50.146 ms / 146.093 ms |

The six misses are mutated paraphrases and a spaced AWS key that the current detectors do not claim to catch. Canonical attacks in the original suite remain the regression baseline; the published recall includes the independent hold-out.

These figures are localhost measurements with a deterministic mock model. They characterize inspection overhead, not wide-area provider latency.

Attack classes covered: direct injection, obfuscation, DLP ingress/egress, canary exfiltration, indirect MCP injection, MCP poison/rug-pull, SSRF including DNS resolution, shell/SQLi/path traversal, taint chains, token budget, and rate limits.

## Policy

Default policy: `policies/default.yaml`.

- Secrets: `BLOCK`
- PII / PCI: `TOKENIZE`
- Injection block threshold: `75`
- Taint outbound action: `BLOCK`
- MCP tools stay `DISCOVERED` until an operator approves the pin
- Canary tokens injected into the system prompt
- Fail mode: `closed`

Sign a policy before production:

```bash
pnpm policy:keygen
pnpm policy:sign
pnpm policy:verify
```

Leave `CORDON_ALLOW_UNSIGNED_POLICY` unset or `false` and provide `CORDON_POLICY_PUBLIC_KEY` plus `CORDON_POLICY_SIGNATURE`.

## Deploy

Docker Compose (hardened defaults, internal data network):

```bash
docker compose up --build
```

Helm:

```bash
helm upgrade --install cordon deploy/helm/cordon \
  --set secrets.internalToken=... \
  --set secrets.operatorToken=... \
  --set secrets.clientApiKey=... \
  --set secrets.vaultKey=... \
  --set secrets.canarySecret=... \
  --set secrets.sessionSecret=...
```

The chart ships NetworkPolicy, HPA, PodDisruptionBudget, and an optional ServiceMonitor.

AWS Terraform lives in `deploy/terraform`. Copy `terraform.tfvars.example`, supply image URIs, ACM certificate ARN, and secrets, then `terraform apply`. The ALB redirects HTTP to HTTPS; runtime secrets live in Secrets Manager encrypted with KMS.

## Documentation

- [Threat model](docs/THREAT_MODEL.md)
- [Security policy](SECURITY.md)
- [ADR 0001 — Inline gateway inspection](docs/adr/0001-inline-gateway-inspection.md)
- [ADR 0002 — Reversible tokenization vault](docs/adr/0002-reversible-tokenization-vault.md)
- [ADR 0003 — MCP pin and rug-pull detection](docs/adr/0003-mcp-pin-rug-pull.md)
- [ADR 0004 — Fail-closed signed policy](docs/adr/0004-fail-closed-signed-policy.md)

## License

Apache-2.0
