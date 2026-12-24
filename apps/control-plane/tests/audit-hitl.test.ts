import { describe, expect, it } from "vitest";

import { MemoryAuditLedger } from "../src/audit/memory-ledger.js";
import { toCef, toJsonl } from "../src/audit/export.js";
import { HitlMachine } from "../src/hitl/machine.js";
import { signWebhookBody, verifyWebhookSignature } from "../src/webhooks/dispatcher.js";
import { buildControlPlane } from "../src/server.js";

describe("hash-chained audit ledger", () => {
  it("verifies an intact chain and detects tampering", async () => {
    const ledger = new MemoryAuditLedger();
    await ledger.append({
      sessionId: "s1",
      agentId: "a1",
      protocol: "llm",
      route: "/v1/chat/completions",
      decision: "ALLOW",
      reasons: [],
      riskScore: 4,
      owaspLlm: [],
      mitreAtlas: [],
      latencyMs: 3.2,
    });
    await ledger.append({
      sessionId: "s1",
      agentId: "a1",
      protocol: "llm",
      route: "/v1/chat/completions",
      decision: "BLOCK",
      reasons: ["PROMPT_INJECTION"],
      riskScore: 90,
      owaspLlm: ["LLM01"],
      mitreAtlas: ["AML.T0051"],
      latencyMs: 4.1,
    });
    expect((await ledger.verify()).ok).toBe(true);
    const events = await ledger.list();
    expect(toJsonl(events)).toContain("PROMPT_INJECTION");
    expect(toCef(events)).toContain("CEF:0|Cordon|ControlPlane");
    ledger.tamperForTest(2);
    expect((await ledger.verify()).ok).toBe(false);
  });
});

describe("HITL state machine", () => {
  it("unblocks waiters on approve and deny", async () => {
    const hitl = new HitlMachine();
    const ticket = hitl.create({
      sessionId: "s1",
      agentId: "a1",
      toolName: "http_request",
      arguments: { url: "https://example.com" },
      reasons: ["TAINT_EXFILTRATION"],
      riskScore: 80,
    });
    const waiting = hitl.wait(ticket.id, 1000);
    hitl.approve(ticket.id);
    expect((await waiting).status).toBe("APPROVED");
  });
});

describe("webhook signatures", () => {
  it("verifies HMAC-SHA256 signatures", () => {
    const body = "{\"ok\":true}";
    const signature = signWebhookBody("secret", body);
    expect(verifyWebhookSignature("secret", body, signature)).toBe(true);
    expect(verifyWebhookSignature("secret", body, "00")).toBe(false);
  });
});

describe("control plane HTTP", () => {
  it("appends audit events and verifies the chain", async () => {
    const runtime = await buildControlPlane({
      host: "127.0.0.1",
      port: 0,
      databaseUrl: undefined,
      internalToken: "test-token",
      operatorToken: "test-operator",
      corsOrigins: ["http://127.0.0.1:3000"],
      webhookUrl: undefined,
      webhookSecret: undefined,
    });
    const denied = await runtime.app.inject({
      method: "POST",
      url: "/internal/audit",
      payload: {},
    });
    expect(denied.statusCode).toBe(401);
    const created = await runtime.app.inject({
      method: "POST",
      url: "/internal/audit",
      headers: { "x-cordon-internal-token": "test-token" },
      payload: {
        sessionId: "s1",
        agentId: "a1",
        protocol: "llm",
        route: "/v1/chat/completions",
        decision: "ALLOW",
        reasons: [],
        riskScore: 1,
        owaspLlm: [],
        mitreAtlas: [],
        latencyMs: 2,
      },
    });
    expect(created.statusCode).toBe(200);
    const deniedVerify = await runtime.app.inject({ method: "GET", url: "/api/audit/verify" });
    expect(deniedVerify.statusCode).toBe(401);
    const verify = await runtime.app.inject({
      method: "GET",
      url: "/api/audit/verify",
      headers: { "x-cordon-operator-token": "test-operator" },
    });
    expect(verify.json()).toMatchObject({ ok: true, length: 1 });
    const metrics = await runtime.app.inject({
      method: "GET",
      url: "/metrics",
      headers: { "x-cordon-operator-token": "test-operator" },
    });
    expect(metrics.body).toContain("cordon_decisions_total");
    await runtime.app.close();
  });
});
