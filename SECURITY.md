# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Report suspected vulnerabilities privately to the maintainers. Include:

- Affected component (`gateway`, `engine`, `vault`, `control-plane`, `dashboard`)
- Reproduction steps against a local stack
- Impact on confidentiality, integrity, or availability
- Whether the issue is exploitable with default policy

Do not open a public issue for an unfixed vulnerability.

We aim to acknowledge reports within 3 business days and to ship a fix or mitigation for confirmed high-severity issues as quickly as the change can be tested against the red-team suite.

## Scope

In scope:

- Inspection bypasses (injection, DLP, canary, taint, MCP pin, SSRF, tool guards)
- Vault key handling and token rehydration authorization
- Audit ledger integrity
- Control-plane authentication for `/internal/*`
- Policy signature verification

Out of scope:

- Denial of service against a deployment that disabled rate limits
- Findings that require a compromised host or stolen vault key
- Issues in third-party model providers

## Secure defaults

- Fail closed (`CORDON_FAIL_MODE=closed`)
- Unsigned policies refused unless `CORDON_ALLOW_UNSIGNED_POLICY=true`
- Data-plane routes require `CORDON_CLIENT_API_KEY`
- Session tokens are HMAC-signed and bound to the API key principal
- Operator routes require `x-cordon-operator-token`
- Internal control-plane routes require `x-cordon-internal-token`
- Vault rehydration requires the operator token plus `x-cordon-rehydrate: true`
- CORS is an explicit origin allowlist
- Secrets blocked, PII/PCI tokenized
- Redis and Postgres stay on the internal network in Compose

Rotate `CORDON_VAULT_KEY`, `CORDON_CANARY_SECRET`, `CORDON_INTERNAL_TOKEN`, `CORDON_OPERATOR_TOKEN`, `CORDON_CLIENT_API_KEY`, and `CORDON_SESSION_SECRET` independently. Never commit them.
