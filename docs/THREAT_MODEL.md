# Cordon threat model

## System

Cordon sits between agent runtimes and upstream LLM / MCP servers. Clients send OpenAI-compatible, Anthropic, or MCP traffic to the gateway. The gateway inspects, optionally transforms, and either forwards or blocks. The control plane records decisions. The dashboard is an operator console, not a policy enforcement point.

Trust boundaries:

1. Untrusted client / agent process
2. Cordon gateway (enforcement)
3. Control plane (audit, HITL, metrics)
4. Upstream model and MCP servers (untrusted output)
5. Operator (HITL approvals, policy signatures)

## Assets

- System prompts and canary tokens
- API keys, cloud credentials, private keys in prompts or model output
- PII and PCI data
- Tool side effects: HTTP egress, shell, SQL, filesystem, email, git
- MCP tool descriptors and pins
- Vault plaintext recovered only for authorized rehydration
- Audit hash chain

## Adversaries

| Actor | Capability |
| --- | --- |
| Malicious end user | Direct prompt injection, obfuscation, secret smuggling |
| Compromised tool / MCP server | Indirect injection, poisoned descriptors, rug-pull |
| Curious or buggy agent | SSRF, path traversal, shell metacharacters, SQLi |
| Network attacker on the client path | Replay, session confusion if session IDs are unsigned or guessable |
| Insider operator | Approve HITL, change unsigned policy if signatures are disabled |

Cordon does not assume the upstream model is aligned. Model output is inspected on egress, including streamed chunks with overlap.

## Threats and controls

### Prompt injection (OWASP LLM01)

Direct jailbreaks, delimiter hijacks, and system-prompt extraction are scored after Unicode normalization and recursive deobfuscation (URL, Base64, hex, ROT13, Unicode tags, homoglyphs). Scores at or above the policy block threshold fail closed.

### Sensitive data disclosure (OWASP LLM02)

Checksum-validated DLP covers cloud keys, GitHub/OpenAI/Anthropic/Stripe tokens, JWTs, PEMs, PANs, IBANs, Spanish DNI/NIE, email, and phone numbers. Default policy blocks secrets and tokenizes PII/PCI into the AES-256-GCM vault.

### Canary exfiltration

A per-session canary is injected into the system prompt as Unicode tags. Egress, streamed output, and tool arguments are scanned for the token and encoded variants (Base64, hex, reversed, URL). A hit quarantines the session.

### Indirect injection and MCP trust (OWASP LLM05 / agentic)

Tool results are untrusted. Injection in results is blocked. Tool descriptors are pinned by canonical digest. Description mutation after pin is a rug-pull. Poison markers (`<IMPORTANT>`, hidden instructions, stealth exfil) block listing and subsequent calls.

### Tool abuse and SSRF

URL tools are checked after IP canonicalization (decimal, hex, octal, IPv6-mapped). Loopback, link-local, metadata, RFC1918, and dangerous schemes are blocked. Shell, SQL, and path scanners run on matching tool classes.

### Taint / confused deputy

MCP results label a session `UNTRUSTED_EXTERNAL`. Secrets or PII add sensitive labels. Outbound tools (`http_request`, `send_email`, `execute_shell`, `git_push`) are blocked when both labels are present.

### Abuse of resources

Per-agent sliding-window RPM and daily token/USD budgets are enforced in the gateway. Redis backs these limits when `CORDON_REDIS_URL` is set.

### Audit tampering

Control-plane events are hash-chained. `/api/audit/verify` recomputes the chain.

## Residual risk

- Heuristic injection detection is not a semantic proof of intent. Novel phrasing below threshold can pass.
- Tokenization depends on detector recall. Unknown secret formats may evade DLP.
- In-memory mode does not share rate limits or vault state across gateway replicas. Production must set Redis.
- HITL timeout denies by default, but a compromised operator can approve a dangerous call.
- The dashboard is not an authentication gateway. Put SSO or a private network in front of it.
- Mock upstream endpoints under `/admin/*` are for evaluation only and must not be exposed in production.

## Evaluation

`pnpm redteam:run` executes 118 attacks (canonical plus mutated hold-out) and 28 benign controls. The 2026-12-24 local run recorded recall 0.9492, precision 1.0, F1 0.9739, and FPR 0.0, with six mutated misses left unfitted. `pnpm redteam:bench` recorded 224.91 req/s at concurrency 8 with p95 50.146 ms on the same host.
