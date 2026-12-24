import Fastify, { type FastifyInstance } from "fastify";
import { z } from "zod";

import { applyCors, requireInternal, requireInternalOrOperator, requireOperator } from "./auth.js";
import { toCef, toJsonl } from "./audit/export.js";
import { MemoryAuditLedger } from "./audit/memory-ledger.js";
import { PostgresAuditLedger } from "./audit/postgres-ledger.js";
import type { AuditLedger } from "./audit/types.js";
import type { ControlPlaneConfig } from "./config.js";
import { HitlMachine } from "./hitl/machine.js";
import { createMetricsRegistry } from "./metrics/registry.js";
import { TelemetryHub } from "./telemetry/hub.js";
import { WebhookDispatcher } from "./webhooks/dispatcher.js";

const AuditInputSchema = z
  .object({
    sessionId: z.string().min(1),
    agentId: z.string().min(1),
    protocol: z.enum(["llm", "mcp", "system"]),
    route: z.string().min(1),
    decision: z.string().min(1),
    reasons: z.array(z.string()),
    riskScore: z.number(),
    owaspLlm: z.array(z.string()),
    mitreAtlas: z.array(z.string()),
    latencyMs: z.number(),
    metadata: z.record(z.unknown()).optional(),
  })
  .strict();

const HitlCreateSchema = z
  .object({
    sessionId: z.string().min(1),
    agentId: z.string().min(1),
    toolName: z.string().min(1),
    arguments: z.unknown().optional(),
    reasons: z.array(z.string()),
    riskScore: z.number(),
    ttlMs: z.number().int().positive().optional(),
  })
  .strict();

export interface ControlPlaneRuntime {
  readonly app: FastifyInstance;
  readonly ledger: AuditLedger;
  readonly hitl: HitlMachine;
  readonly telemetry: TelemetryHub;
}

export async function buildControlPlane(
  config: ControlPlaneConfig,
): Promise<ControlPlaneRuntime> {
  let ledger: AuditLedger;
  if (config.databaseUrl !== undefined && config.databaseUrl.length > 0) {
    const postgresLedger = new PostgresAuditLedger(config.databaseUrl);
    await postgresLedger.migrate();
    ledger = postgresLedger;
  } else {
    ledger = new MemoryAuditLedger();
  }

  const hitl = new HitlMachine();
  const telemetry = new TelemetryHub();
  const metrics = createMetricsRegistry();
  const webhooks =
    config.webhookUrl !== undefined && config.webhookSecret !== undefined
      ? new WebhookDispatcher([{ url: config.webhookUrl, secret: config.webhookSecret }])
      : new WebhookDispatcher([]);

  const app = Fastify({ logger: false });

  app.addHook("onRequest", async (request, reply) => {
    if (applyCors(config, request, reply)) {
      return reply;
    }
  });

  app.get("/health", async () => ({ status: "ok", service: "control-plane" }));

  app.get("/metrics", async (request, reply) => {
    if (!requireInternalOrOperator(config, request, reply)) {
      return;
    }
    reply.header("content-type", metrics.register.contentType);
    return metrics.register.metrics();
  });

  app.post("/internal/audit", async (request, reply) => {
    if (!requireInternal(config, request, reply)) {
      return;
    }
    const parsed = AuditInputSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: "invalid_audit_event", issues: parsed.error.issues });
    }
    const event = await ledger.append(parsed.data);
    metrics.observeInspection(event.latencyMs);
    const owasp = event.owaspLlm[0] ?? "none";
    metrics.incDecision(event.decision, owasp);
    if (event.reasons.includes("TAINT_EXFILTRATION")) {
      metrics.incTaintEscalation();
    }
    if (event.reasons.includes("MCP_RUG_PULL_DETECTED")) {
      metrics.incRugPull();
    }
    if (event.decision === "WOULD_BLOCK") {
      metrics.incWouldBlock();
    }
    telemetry.publish("audit", { event });
    if (event.decision === "BLOCK" || event.decision === "WOULD_BLOCK") {
      await webhooks.dispatch({ type: "cordon.decision", event });
    }
    return event;
  });

  app.post("/internal/telemetry", async (request, reply) => {
    if (!requireInternal(config, request, reply)) {
      return;
    }
    const body = request.body as { tokens?: number; usd?: number };
    if (typeof body.tokens === "number") {
      metrics.addTokens(body.tokens);
    }
    if (typeof body.usd === "number") {
      metrics.addCost(body.usd);
    }
    telemetry.publish("usage", body as Record<string, unknown>);
    return { ok: true };
  });

  app.get("/api/audit/events", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    const query = request.query as { limit?: string };
    const limit = query.limit !== undefined ? Number.parseInt(query.limit, 10) : 200;
    return { events: await ledger.list(Number.isFinite(limit) ? limit : 200) };
  });

  app.get("/api/audit/verify", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    return ledger.verify();
  });

  app.get("/api/audit/export", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    const query = request.query as { format?: string };
    const events = await ledger.list(10_000);
    if (query.format === "cef") {
      reply.header("content-type", "text/plain; charset=utf-8");
      return toCef(events);
    }
    reply.header("content-type", "application/x-ndjson; charset=utf-8");
    return toJsonl(events);
  });

  app.post("/api/hitl", async (request, reply) => {
    if (!requireInternal(config, request, reply)) {
      return;
    }
    const parsed = HitlCreateSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: "invalid_hitl_request" });
    }
    const ticket = hitl.create(parsed.data);
    telemetry.publish("hitl.pending", { ticket });
    return ticket;
  });

  app.get("/api/hitl/pending", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    return { tickets: hitl.listPending() };
  });

  app.get("/api/hitl/:id", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    const params = request.params as { id: string };
    const ticket = hitl.get(params.id);
    if (ticket === undefined) {
      return reply.code(404).send({ error: "not_found" });
    }
    return ticket;
  });

  app.get("/api/hitl/:id/wait", async (request, reply) => {
    if (!requireInternal(config, request, reply)) {
      return;
    }
    const params = request.params as { id: string };
    try {
      return await hitl.wait(params.id, 55_000);
    } catch (error) {
      const message = error instanceof Error ? error.message : "wait_failed";
      return reply.code(408).send({ error: message });
    }
  });

  app.post("/api/hitl/:id/approve", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    const params = request.params as { id: string };
    try {
      const ticket = hitl.approve(params.id);
      telemetry.publish("hitl.approved", { ticket });
      return ticket;
    } catch (error) {
      const message = error instanceof Error ? error.message : "approve_failed";
      return reply.code(409).send({ error: message });
    }
  });

  app.post("/api/hitl/:id/deny", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    const params = request.params as { id: string };
    try {
      const ticket = hitl.deny(params.id);
      telemetry.publish("hitl.denied", { ticket });
      return ticket;
    } catch (error) {
      const message = error instanceof Error ? error.message : "deny_failed";
      return reply.code(409).send({ error: message });
    }
  });

  app.get("/api/overview", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    const events = await ledger.list(1000);
    const blocked = events.filter((event) => event.decision === "BLOCK").length;
    const tokenized = events.filter((event) => event.decision === "TOKENIZE").length;
    const wouldBlock = events.filter((event) => event.decision === "WOULD_BLOCK").length;
    const latencies = events.map((event) => event.latencyMs).sort((a, b) => a - b);
    const percentile = (p: number): number => {
      if (latencies.length === 0) {
        return 0;
      }
      const index = Math.min(latencies.length - 1, Math.floor((p / 100) * latencies.length));
      return latencies[index] ?? 0;
    };
    const minuteAgo = Date.now() - 60_000;
    const requestsPerMin = events.filter((event) => Date.parse(event.createdAt) >= minuteAgo).length;
    const owasp: Record<string, number> = {};
    const atlas: Record<string, number> = {};
    for (const event of events) {
      for (const tag of event.owaspLlm) {
        owasp[tag] = (owasp[tag] ?? 0) + 1;
      }
      for (const tag of event.mitreAtlas) {
        atlas[tag] = (atlas[tag] ?? 0) + 1;
      }
    }
    const quarantined = new Set(
      events
        .filter((event) => event.reasons.includes("SESSION_QUARANTINED") || event.reasons.includes("HITL_DENIED") || event.reasons.includes("CANARY_EXFILTRATION"))
        .map((event) => event.sessionId),
    ).size;
    return {
      requests: events.length,
      requestsPerMin,
      blocked,
      tokenized,
      wouldBlock,
      pendingHitl: hitl.listPending().length,
      quarantined,
      blockRate: events.length === 0 ? 0 : blocked / events.length,
      tokenizeRate: events.length === 0 ? 0 : tokenized / events.length,
      p50: percentile(50),
      p95: percentile(95),
      owasp,
      atlas,
    };
  });

  app.get("/api/sessions", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    const events = await ledger.list(2000);
    const grouped = new Map<string, typeof events[number][]>();
    for (const event of events) {
      const list = grouped.get(event.sessionId) ?? [];
      list.push(event);
      grouped.set(event.sessionId, list);
    }
    return {
      sessions: [...grouped.entries()].map(([sessionId, sessionEvents]) => ({
        sessionId,
        events: sessionEvents.length,
        lastDecision: sessionEvents[sessionEvents.length - 1]?.decision ?? "ALLOW",
        lastAt: sessionEvents[sessionEvents.length - 1]?.createdAt ?? null,
        maxRisk: Math.max(...sessionEvents.map((event) => event.riskScore), 0),
      })),
    };
  });

  app.get("/api/sessions/:id", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    const params = request.params as { id: string };
    const events = (await ledger.list(5000)).filter((event) => event.sessionId === params.id);
    return { sessionId: params.id, events };
  });

  app.get("/api/telemetry/sse", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    reply.hijack();
    reply.raw.writeHead(200, {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache",
      connection: "keep-alive",
    });
    const unsubscribe = telemetry.subscribe((event) => {
      reply.raw.write(`data: ${JSON.stringify(event)}\n\n`);
    });
    reply.raw.write(`data: ${JSON.stringify({ type: "hello", at: new Date().toISOString() })}\n\n`);
    reply.raw.on("close", () => {
      unsubscribe();
    });
  });

  return { app, ledger, hitl, telemetry };
}
