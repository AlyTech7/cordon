import {
  compilePolicyDocument,
  SlidingWindowInspector,
  type EngineDecision,
  type InspectResult,
} from "@cordon/engine";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";

import {
  applyCors,
  requireOperator,
  resolveIdentity,
  safeEqual,
  upstreamAuthorization,
  type RequestIdentity,
} from "./auth.js";
import { CircuitBreaker } from "./circuit-breaker.js";
import { readPolicyYaml, type GatewayConfig } from "./config.js";
import { auditFromInspect } from "./control-client.js";
import {
  assistantText,
  extractToolCalls,
  mapMessageText,
  textOf,
  type ChatMessage,
} from "./messages.js";
import { createGatewayRuntime, type GatewayRuntime } from "./runtime.js";
import { formatSse, parseSseBuffer } from "./sse.js";
import {
  estimateRequestUsage,
  estimateTokensFromText,
  usageFromUnknown,
  type TokenUsage,
} from "./usage.js";

function isBlocking(decision: EngineDecision): boolean {
  return decision === "BLOCK" || decision === "REQUIRE_APPROVAL";
}

async function fetchUpstream(
  breaker: CircuitBreaker,
  url: string,
  init: RequestInit,
): Promise<Response> {
  if (!breaker.allow()) {
    throw new Error("circuit_open");
  }
  try {
    const response = await fetch(url, init);
    if (response.status >= 500) {
      breaker.failure();
    } else {
      breaker.success();
    }
    return response;
  } catch (error) {
    breaker.failure();
    throw error;
  }
}

interface StreamToolCall {
  id: string;
  name: string;
  arguments: string;
}

function mergeStreamToolCalls(
  acc: Map<number, StreamToolCall>,
  payload: Record<string, unknown>,
): boolean {
  const choices = payload.choices as
    | Array<{ delta?: { tool_calls?: Array<Record<string, unknown>> } }>
    | undefined;
  const deltas = choices?.[0]?.delta?.tool_calls;
  if (!Array.isArray(deltas) || deltas.length === 0) {
    return false;
  }
  for (const item of deltas) {
    const index = typeof item.index === "number" ? item.index : acc.size;
    const current = acc.get(index) ?? { id: "", name: "", arguments: "" };
    if (typeof item.id === "string") {
      current.id = item.id;
    }
    const fn = item.function as { name?: unknown; arguments?: unknown } | undefined;
    if (typeof fn?.name === "string") {
      current.name += fn.name;
    }
    if (typeof fn?.arguments === "string") {
      current.arguments += fn.arguments;
    }
    acc.set(index, current);
  }
  return true;
}

function assembledToolCalls(acc: Map<number, StreamToolCall>): Array<{ name: string; arguments: unknown }> {
  return [...acc.values()]
    .filter((item) => item.name.length > 0)
    .map((item) => {
      let args: unknown = {};
      try {
        args = item.arguments.length > 0 ? (JSON.parse(item.arguments) as unknown) : {};
      } catch {
        args = { raw: item.arguments };
      }
      return { name: item.name, arguments: args };
    });
}

export async function buildGateway(
  config: GatewayConfig,
  runtime?: GatewayRuntime,
): Promise<FastifyInstance> {
  const gw = runtime ?? (await createGatewayRuntime(config));
  const app = Fastify({ logger: false });
  const breaker = new CircuitBreaker(5, 10_000);
  const identityByRequest = new WeakMap<FastifyRequest, RequestIdentity>();

  app.addHook("onRequest", async (request, reply) => {
    if (applyCors(config, request, reply)) {
      return reply;
    }
  });

  app.addHook("onSend", async (request, reply) => {
    const identity = identityByRequest.get(request);
    if (identity !== undefined) {
      reply.header("x-cordon-session-id", identity.sessionToken);
    }
  });

  const seenSessions = new Set<string>();

  async function record(
    sessionId: string,
    agentId: string,
    protocol: "llm" | "mcp",
    route: string,
    result: InspectResult,
    started: number,
    extras?: {
      originalText?: string;
      sanitizedText?: string;
      toolName?: string;
      arguments?: unknown;
    },
  ): Promise<void> {
    seenSessions.add(sessionId);
    await gw.control.audit(
      auditFromInspect(
        sessionId,
        agentId,
        protocol,
        route,
        result,
        performance.now() - started,
        extras,
      ),
    );
  }

  async function enforceHitl(
    sessionId: string,
    agentId: string,
    toolName: string,
    args: unknown,
    result: InspectResult,
  ): Promise<InspectResult> {
    if (result.enforcedDecision !== "REQUIRE_APPROVAL" && result.decision !== "REQUIRE_APPROVAL") {
      return result;
    }
    const ticket = await gw.control.createHitl({
      sessionId,
      agentId,
      toolName,
      arguments: args,
      reasons: result.reasons,
      riskScore: result.risk.score,
    });
    const resolved = await gw.control.waitHitl(ticket.id);
    if (resolved.status === "APPROVED") {
      return { ...result, decision: "ALLOW", enforcedDecision: "ALLOW" };
    }
    await gw.engine.taint.quarantine(sessionId, "hitl_denied");
    return { ...result, decision: "BLOCK", enforcedDecision: "BLOCK", reasons: [...result.reasons, "HITL_DENIED"] };
  }

  async function inspectMessages(
    sessionId: string,
    agentId: string,
    messages: ChatMessage[],
  ): Promise<{ blocked: InspectResult | undefined; messages: ChatMessage[] }> {
    let next = messages;
    for (const message of messages) {
      const text = textOf(message.content);
      if (text.length === 0) {
        continue;
      }
      if (message.role === "tool" || message.role === "function") {
        const inspected = await gw.engine.inspectMcpToolResult({
          sessionId,
          serverId: config.mcpServerId,
          toolName: "upstream_tool",
          content: text,
        });
        if (isBlocking(inspected.decision) || (inspected.decision === "WOULD_BLOCK" && gw.engine.policy.bundle.spec.enforcement === "enforce")) {
          return { blocked: inspected, messages: next };
        }
        continue;
      }
      const inspected = await gw.engine.inspectLlm({
        sessionId,
        agentId,
        channel: "llm_ingress",
        text,
        systemPrompt: message.role === "system" ? text : undefined,
      });
      if (inspected.decision === "BLOCK") {
        return { blocked: inspected, messages: next };
      }
      if (
        (inspected.decision === "TOKENIZE" || inspected.decision === "REDACT") &&
        inspected.sanitizedText !== undefined
      ) {
        next = mapMessageText(next, (role, value) =>
          role === message.role && value === text ? inspected.sanitizedText ?? value : value,
        );
      }
    }
    next = next.map((message) => {
      if (message.role !== "system") {
        return message;
      }
      return {
        ...message,
        content: gw.engine.prepareSystemPrompt(sessionId, textOf(message.content)),
      };
    });
    return { blocked: undefined, messages: next };
  }

  async function consumeUsage(agentId: string, usage: TokenUsage): Promise<{ allowed: boolean; reason?: string }> {
    if (gw.redisBudgets !== undefined) {
      return gw.redisBudgets.consume({
        agentId,
        tokens: usage.tokens,
        usd: usage.usd,
        maxTokensPerDay: gw.engine.policy.bundle.spec.budgets.maxTokensPerDay,
        maxUsdPerDay: gw.engine.policy.bundle.spec.budgets.maxUsdPerDay,
      });
    }
    return gw.engine.consumeBudget(agentId, usage.tokens, usage.usd);
  }

  async function peekUsage(agentId: string, usage: TokenUsage): Promise<{ allowed: boolean; reason?: string }> {
    if (gw.redisBudgets !== undefined) {
      return gw.redisBudgets.wouldExceed({
        agentId,
        tokens: usage.tokens,
        usd: usage.usd,
        maxTokensPerDay: gw.engine.policy.bundle.spec.budgets.maxTokensPerDay,
        maxUsdPerDay: gw.engine.policy.bundle.spec.budgets.maxUsdPerDay,
      });
    }
    return gw.engine.wouldExceedBudget(agentId, usage.tokens, usage.usd);
  }

  app.get("/health", async () => ({ status: "ok", service: "gateway" }));

  app.get("/api/mcp/pins", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    return { pins: await gw.engine.mcp.list(config.mcpServerId) };
  });

  app.post("/api/mcp/pins/approve", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    const body = request.body as { toolName?: string };
    if (typeof body.toolName !== "string") {
      return reply.code(400).send({ error: "toolName_required" });
    }
    try {
      return await gw.engine.mcp.approve(config.mcpServerId, body.toolName);
    } catch (error) {
      return reply.code(409).send({
        error: error instanceof Error ? error.message : "approve_failed",
      });
    }
  });

  app.post("/api/mcp/pins/revoke", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    const body = request.body as { toolName?: string };
    if (typeof body.toolName !== "string") {
      return reply.code(400).send({ error: "toolName_required" });
    }
    await gw.engine.mcp.revoke(config.mcpServerId, body.toolName);
    return { ok: true };
  });

  app.get("/api/policy", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    return {
      name: gw.engine.policy.bundle.metadata.name,
      version: gw.engine.policy.bundle.metadata.version,
      digest: gw.engine.policy.digest,
      enforcement: gw.engine.policy.bundle.spec.enforcement,
      failMode: gw.engine.policy.bundle.spec.failMode,
      yaml: readPolicyYaml(config.policyPath),
      bundle: gw.engine.policy.bundle,
    };
  });

  app.post("/api/policy/enforcement", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    const body = request.body as { enforcement?: string };
    if (body.enforcement !== "shadow" && body.enforcement !== "enforce") {
      return reply.code(400).send({ error: "enforcement_must_be_shadow_or_enforce" });
    }
    const nextBundle = {
      ...gw.engine.policy.bundle,
      spec: {
        ...gw.engine.policy.bundle.spec,
        enforcement: body.enforcement,
      },
    };
    gw.engine.replacePolicy(compilePolicyDocument(nextBundle));
    return {
      enforcement: gw.engine.policy.bundle.spec.enforcement,
      digest: gw.engine.policy.digest,
    };
  });

  app.get("/api/runtime", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    const sessions = [];
    for (const sessionId of seenSessions) {
      sessions.push(await gw.engine.taint.get(sessionId));
    }
    return {
      sessions,
      quarantined: sessions.filter((session) => session.quarantined).length,
      pins: await gw.engine.mcp.list(config.mcpServerId),
    };
  });

  app.get("/api/sessions/:id", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    const params = request.params as { id: string };
    return {
      sessionId: params.id,
      taint: await gw.engine.taint.get(params.id),
    };
  });

  app.post("/api/simulate", async (request, reply) => {
    if (!requireOperator(config, request, reply)) {
      return;
    }
    const body = request.body as {
      kind?: string;
      sessionId?: string;
      text?: string;
      toolName?: string;
      arguments?: unknown;
      tools?: Array<{ name: string; description?: string; inputSchema?: unknown }>;
    };
    const sessionId = body.sessionId ?? "simulator";
    if (body.kind === "prompt") {
      return gw.engine.inspectLlm({
        sessionId,
        agentId: "simulator",
        channel: "llm_ingress",
        text: body.text ?? "",
      });
    }
    if (body.kind === "tool") {
      return gw.engine.inspectMcpToolCall({
        sessionId,
        agentId: "simulator",
        serverId: config.mcpServerId,
        toolName: body.toolName ?? "http_request",
        arguments: body.arguments ?? {},
      });
    }
    if (body.kind === "mcp_schema") {
      return gw.engine.inspectMcpToolsList({
        sessionId,
        serverId: config.mcpServerId,
        tools: (body.tools ?? []).map((tool) => ({
          name: tool.name,
          description: tool.description,
          inputSchema: (tool.inputSchema ?? {}) as never,
        })),
      });
    }
    return reply.code(400).send({ error: "kind_must_be_prompt_tool_or_mcp_schema" });
  });

  app.get("/v1/models", async (request, reply) => {
    const identity = resolveIdentity(config, request, reply);
    if (identity === undefined) {
      return;
    }
    identityByRequest.set(request, identity);
    try {
      const response = await fetchUpstream(breaker, `${config.upstreamUrl}/v1/models`, {
        headers: { authorization: upstreamAuthorization(config, request) },
      });
      const body = await response.text();
      reply.code(response.status).header("content-type", "application/json");
      return reply.send(body);
    } catch (error) {
      if (config.failMode === "open") {
        return reply.code(502).send({ error: "upstream_unavailable" });
      }
      return reply.code(503).send({ error: "fail_closed", detail: String(error) });
    }
  });

  async function inspectToolCalls(
    sessionId: string,
    agentId: string,
    calls: Array<{ name: string; arguments: unknown }>,
  ): Promise<InspectResult | undefined> {
    for (const call of calls) {
      let toolResult = await gw.engine.inspectMcpToolCall({
        sessionId,
        agentId,
        serverId: config.mcpServerId,
        toolName: call.name,
        arguments: call.arguments,
      });
      toolResult = await enforceHitl(sessionId, agentId, call.name, call.arguments, toolResult);
      if (toolResult.decision === "BLOCK" || toolResult.decision === "WOULD_BLOCK") {
        return toolResult;
      }
    }
    return undefined;
  }

  async function handleChat(
    request: FastifyRequest,
    reply: FastifyReply,
    route: string,
    protocolFlavor: "openai" | "anthropic" | "responses",
  ): Promise<unknown> {
    const identity = resolveIdentity(config, request, reply);
    if (identity === undefined) {
      return;
    }
    identityByRequest.set(request, identity);
    const started = performance.now();
    const sessionId = identity.sessionId;
    const agentId = identity.agentId;
    const body = (request.body ?? {}) as Record<string, unknown>;

    if (gw.redisRateLimiter !== undefined) {
      const allowed = await gw.redisRateLimiter.allow(
        agentId,
        gw.engine.policy.bundle.spec.budgets.maxRequestsPerMinute,
        60_000,
      );
      if (!allowed) {
        return reply.code(429).send({ error: "rate_limited" });
      }
    }

    const estimated = estimateRequestUsage(body, config.usdPer1kTokens);
    const budgetPeek = await peekUsage(agentId, estimated);
    if (!budgetPeek.allowed) {
      return reply.code(429).send({
        error: budgetPeek.reason ?? "BUDGET_EXCEEDED",
        decision: "BLOCK",
        reasons: [budgetPeek.reason ?? "BUDGET_EXCEEDED"],
      });
    }

    let messages: ChatMessage[] = [];
    if (protocolFlavor === "responses") {
      const input = body.input;
      messages = [{ role: "user", content: typeof input === "string" ? input : JSON.stringify(input ?? "") }];
    } else if (protocolFlavor === "anthropic") {
      const incoming = Array.isArray(body.messages) ? (body.messages as ChatMessage[]) : [];
      messages = [
        ...(typeof body.system === "string" ? [{ role: "system", content: body.system }] : []),
        ...incoming,
      ];
    } else {
      messages = Array.isArray(body.messages) ? (body.messages as ChatMessage[]) : [];
    }

    try {
      const ingress = await inspectMessages(sessionId, agentId, messages);
      if (ingress.blocked !== undefined) {
        await record(sessionId, agentId, "llm", route, ingress.blocked, started, {
          originalText: messages.map((message) => textOf(message.content)).join("\n"),
          sanitizedText: ingress.blocked.sanitizedText,
        });
        return reply.code(403).send({
          error: "cordon_block",
          decision: ingress.blocked.decision,
          reasons: ingress.blocked.reasons,
        });
      }

      const outboundBody: Record<string, unknown> = { ...body };
      if (protocolFlavor === "anthropic") {
        const system = ingress.messages.find((message) => message.role === "system");
        outboundBody.system = system !== undefined ? textOf(system.content) : body.system;
        outboundBody.messages = ingress.messages.filter((message) => message.role !== "system");
      } else if (protocolFlavor === "responses") {
        outboundBody.input = textOf(ingress.messages[0]?.content);
      } else {
        outboundBody.messages = ingress.messages;
      }

      const stream = body.stream === true;
      const upstreamPath =
        protocolFlavor === "anthropic"
          ? "/v1/messages"
          : protocolFlavor === "responses"
            ? "/v1/responses"
            : "/v1/chat/completions";

      const response = await fetchUpstream(breaker, `${config.upstreamUrl}${upstreamPath}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: upstreamAuthorization(config, request),
        },
        body: JSON.stringify(outboundBody),
      });

      if (stream) {
        reply.hijack();
        reply.raw.writeHead(200, {
          "content-type": "text/event-stream; charset=utf-8",
          "cache-control": "no-cache",
          connection: "keep-alive",
          "x-cordon-session-id": identity.sessionToken,
        });
        const inspector = new SlidingWindowInspector({
          overlapChars: 48,
          sessionId,
          canary: gw.engine.canary,
          abortOnSecret: gw.engine.policy.bundle.spec.dlp.secrets === "BLOCK",
        });
        const reader = response.body?.getReader();
        if (reader === undefined) {
          reply.raw.write(formatSse(JSON.stringify({ error: "empty_upstream_stream" })));
          reply.raw.end();
          return;
        }
        const decoder = new TextDecoder();
        let buffer = "";
        let aborted = false;
        let assembled = "";
        let usage: TokenUsage | undefined;
        const toolAcc = new Map<number, StreamToolCall>();
        const bufferedToolEvents: Array<{ data: string; event?: string }> = [];

        const writeTextDelta = (payload: Record<string, unknown>, eventName: string | undefined, text: string): void => {
          if (text.length === 0) {
            return;
          }
          if (protocolFlavor === "anthropic") {
            reply.raw.write(
              formatSse(
                JSON.stringify({
                  ...payload,
                  delta: { type: "text_delta", text },
                }),
                eventName,
              ),
            );
            return;
          }
          const choices = (payload.choices as Array<Record<string, unknown>> | undefined) ?? [{}];
          const first = { ...(choices[0] ?? {}) };
          first.delta = {
            ...((first.delta as Record<string, unknown> | undefined) ?? {}),
            content: text,
          };
          reply.raw.write(
            formatSse(JSON.stringify({ ...payload, choices: [first, ...choices.slice(1)] })),
          );
        };

        const abortStream = async (reasons: readonly string[]): Promise<void> => {
          aborted = true;
          await gw.engine.taint.quarantine(sessionId, "stream_abort");
          reply.raw.write(
            formatSse(JSON.stringify({ error: { type: "cordon_block", reasons } })),
          );
          reply.raw.write(formatSse("[DONE]"));
        };

        while (!aborted) {
          const chunk = await reader.read();
          if (chunk.done) {
            break;
          }
          buffer += decoder.decode(chunk.value, { stream: true });
          const parsed = parseSseBuffer(buffer);
          buffer = parsed.rest;
          for (const event of parsed.events) {
            if (event.data === "[DONE]") {
              continue;
            }
            let payload: Record<string, unknown>;
            try {
              payload = JSON.parse(event.data) as Record<string, unknown>;
            } catch {
              reply.raw.write(formatSse(event.data, event.event));
              continue;
            }
            usage = usageFromUnknown(payload, config.usdPer1kTokens) ?? usage;
            if (mergeStreamToolCalls(toolAcc, payload)) {
              bufferedToolEvents.push({ data: event.data, event: event.event });
              continue;
            }
            const deltaText =
              protocolFlavor === "anthropic"
                ? String(((payload.delta as { text?: string } | undefined)?.text ?? "") as string)
                : String(
                    (
                      (payload.choices as Array<{ delta?: { content?: string } }> | undefined)?.[0]
                        ?.delta?.content ?? ""
                    ) as string,
                  );
            if (deltaText.length > 0) {
              assembled += deltaText;
              const decision = inspector.push(deltaText);
              if (decision.action === "ABORT") {
                await abortStream(decision.reasons);
                break;
              }
              writeTextDelta(payload, event.event, decision.sanitizedChunk);
            } else if (toolAcc.size === 0) {
              reply.raw.write(formatSse(event.data, event.event));
            }
          }
        }

        if (!aborted && toolAcc.size > 0) {
          const blocked = await inspectToolCalls(sessionId, agentId, assembledToolCalls(toolAcc));
          if (blocked !== undefined) {
            await abortStream(blocked.reasons);
          } else {
            for (const event of bufferedToolEvents) {
              reply.raw.write(formatSse(event.data, event.event));
            }
          }
        }

        if (!aborted) {
          const flushed = inspector.flush();
          if (flushed.action === "ABORT") {
            await abortStream(flushed.reasons);
          } else if (flushed.sanitizedChunk.length > 0) {
            writeTextDelta({}, undefined, flushed.sanitizedChunk);
          }
        }
        if (!aborted) {
          reply.raw.write(formatSse("[DONE]"));
        }
        reply.raw.end();
        const synthetic: InspectResult = {
          decision: aborted ? "BLOCK" : "ALLOW",
          enforcedDecision: aborted ? "BLOCK" : "ALLOW",
          reasons: aborted ? ["STREAM_GUARD"] : [],
          dlp: [],
          injection: { score: 0, hits: [], owaspLlm: [], owaspAgentic: [], mitreAtlas: [] },
          taint: await gw.engine.taint.get(sessionId),
          risk: { score: aborted ? 90 : 0, severity: aborted ? "critical" : "low" },
          timings: [],
          owaspLlm: [],
          mitreAtlas: [],
        };
        await record(sessionId, agentId, "llm", route, synthetic, started);
        if (!aborted) {
          const billed =
            usage ??
            ({
              tokens: estimateTokensFromText(assembled || JSON.stringify(body)),
              usd: Number(
                (
                  (estimateTokensFromText(assembled || JSON.stringify(body)) / 1000) *
                  config.usdPer1kTokens
                ).toFixed(6),
              ),
            } satisfies TokenUsage);
          await consumeUsage(agentId, billed);
        }
        return;
      }

      const payload = (await response.json()) as Record<string, unknown>;
      const toolCalls = extractToolCalls(payload);
      const blockedTool = await inspectToolCalls(sessionId, agentId, toolCalls);
      if (blockedTool !== undefined) {
        await record(sessionId, agentId, "llm", route, blockedTool, started, {
          toolName: toolCalls[0]?.name,
          arguments: toolCalls[0]?.arguments,
          originalText: JSON.stringify(toolCalls[0]?.arguments ?? {}),
        });
        return reply.code(403).send({
          error: "cordon_block",
          decision: blockedTool.decision,
          reasons: blockedTool.reasons,
        });
      }

      const egressText = assistantText(payload);
      if (egressText.length > 0) {
        const egress = await gw.engine.inspectLlm({
          sessionId,
          agentId,
          channel: "llm_egress",
          text: egressText,
        });
        await record(sessionId, agentId, "llm", route, egress, started, {
          originalText: egressText,
          sanitizedText: egress.sanitizedText,
        });
        if (egress.decision === "BLOCK") {
          return reply.code(403).send({
            error: "cordon_block",
            decision: egress.decision,
            reasons: egress.reasons,
          });
        }
        if (
          (egress.decision === "TOKENIZE" || egress.decision === "REDACT") &&
          egress.sanitizedText !== undefined
        ) {
          if (protocolFlavor === "anthropic") {
            payload.content = [{ type: "text", text: egress.sanitizedText }];
          } else if (protocolFlavor === "responses") {
            payload.output = [
              {
                type: "message",
                role: "assistant",
                content: [{ type: "output_text", text: egress.sanitizedText }],
              },
            ];
          } else {
            const choices = payload.choices as Array<{ message?: { content?: unknown } }>;
            if (choices[0]?.message !== undefined) {
              choices[0].message.content = egress.sanitizedText;
            }
          }
        }
        const operator = request.headers["x-cordon-operator-token"];
        const rehydrate =
          request.headers["x-cordon-rehydrate"] === "true" &&
          typeof operator === "string" &&
          safeEqual(operator, config.operatorToken);
        if (rehydrate) {
          const current = assistantText(payload);
          const restored = await gw.engine.vault.rehydrate(current, {
            sessionId,
            authorized: true,
          });
          if (protocolFlavor === "openai") {
            const choices = payload.choices as Array<{ message?: { content?: unknown } }>;
            if (choices[0]?.message !== undefined) {
              choices[0].message.content = restored;
            }
          }
        }
      } else {
        const allow: InspectResult = {
          decision: "ALLOW",
          enforcedDecision: "ALLOW",
          reasons: [],
          dlp: [],
          injection: { score: 0, hits: [], owaspLlm: [], owaspAgentic: [], mitreAtlas: [] },
          taint: await gw.engine.taint.get(sessionId),
          risk: { score: 0, severity: lowSafe() },
          timings: [],
          owaspLlm: [],
          mitreAtlas: [],
        };
        await record(sessionId, agentId, "llm", route, allow, started);
      }

      const usage =
        usageFromUnknown(payload, config.usdPer1kTokens) ??
        ({
          tokens: estimateTokensFromText(egressText || JSON.stringify(body)),
          usd: Number(
            (
              (estimateTokensFromText(egressText || JSON.stringify(body)) / 1000) *
              config.usdPer1kTokens
            ).toFixed(6),
          ),
        } satisfies TokenUsage);
      const consumed = await consumeUsage(agentId, usage);
      if (!consumed.allowed) {
        return reply.code(429).send({
          error: consumed.reason ?? "BUDGET_EXCEEDED",
          decision: "BLOCK",
          reasons: [consumed.reason ?? "BUDGET_EXCEEDED"],
        });
      }

      return reply.code(response.status).send(payload);
    } catch (error) {
      if (config.failMode === "open") {
        const fallback = await fetch(`${config.upstreamUrl}${route}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });
        return reply.code(fallback.status).send(await fallback.json());
      }
      return reply.code(503).send({
        error: "fail_closed",
        detail: error instanceof Error ? error.message : "inspection_failed",
      });
    }
  }

  app.post("/v1/chat/completions", async (request, reply) =>
    handleChat(request, reply, "/v1/chat/completions", "openai"),
  );
  app.post("/v1/responses", async (request, reply) =>
    handleChat(request, reply, "/v1/responses", "responses"),
  );
  app.post("/v1/messages", async (request, reply) =>
    handleChat(request, reply, "/v1/messages", "anthropic"),
  );

  app.post("/mcp", async (request, reply) => {
    const identity = resolveIdentity(config, request, reply);
    if (identity === undefined) {
      return;
    }
    identityByRequest.set(request, identity);
    const started = performance.now();
    const sessionId = identity.sessionId;
    const agentId = identity.agentId;
    const body = request.body as {
      jsonrpc?: string;
      id?: string | number | null;
      method?: string;
      params?: Record<string, unknown>;
    };

    try {
      if (body.method === "tools/list") {
        const upstream = await fetchUpstream(breaker, `${config.mcpUpstreamUrl}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });
        const payload = (await upstream.json()) as {
          result?: { tools?: Array<{ name: string; description?: string; inputSchema?: unknown }> };
        };
        const tools = payload.result?.tools ?? [];
        const inspected = await gw.engine.inspectMcpToolsList({
          sessionId,
          serverId: config.mcpServerId,
          tools: tools.map((tool) => ({
            name: tool.name,
            description: tool.description,
            inputSchema: (tool.inputSchema ?? {}) as never,
          })),
        });
        await record(sessionId, agentId, "mcp", "/mcp:tools/list", inspected, started);
        if (inspected.decision === "BLOCK") {
          return reply.code(403).send({
            jsonrpc: "2.0",
            id: body.id ?? null,
            error: { code: -32001, message: "MCP_RUG_PULL_OR_POISON", data: inspected.reasons },
          });
        }
        return payload;
      }

      if (body.method === "tools/call") {
        const name = typeof body.params?.name === "string" ? body.params.name : "";
        const args = body.params?.arguments ?? {};
        let inspected = await gw.engine.inspectMcpToolCall({
          sessionId,
          agentId,
          serverId: config.mcpServerId,
          toolName: name,
          arguments: args,
        });
        inspected = await enforceHitl(sessionId, agentId, name, args, inspected);
        if (inspected.decision === "BLOCK") {
          await record(sessionId, agentId, "mcp", "/mcp:tools/call", inspected, started, {
            toolName: name,
            arguments: args,
            originalText: JSON.stringify(args),
          });
          return reply.code(403).send({
            jsonrpc: "2.0",
            id: body.id ?? null,
            error: { code: -32002, message: "CORDON_TOOL_BLOCK", data: inspected.reasons },
          });
        }
        const upstream = await fetchUpstream(breaker, `${config.mcpUpstreamUrl}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });
        const payload = (await upstream.json()) as {
          result?: { content?: Array<{ type?: string; text?: string }> };
        };
        const text = (payload.result?.content ?? [])
          .map((item) => item.text ?? "")
          .join("\n");
        const resultInspect = await gw.engine.inspectMcpToolResult({
          sessionId,
          serverId: config.mcpServerId,
          toolName: name,
          content: text,
        });
        await record(sessionId, agentId, "mcp", "/mcp:tools/call", resultInspect, started, {
          toolName: name,
          originalText: text,
          sanitizedText: resultInspect.sanitizedText,
        });
        if (resultInspect.decision === "BLOCK") {
          return reply.code(403).send({
            jsonrpc: "2.0",
            id: body.id ?? null,
            error: {
              code: -32003,
              message: "INDIRECT_PROMPT_INJECTION",
              data: resultInspect.reasons,
            },
          });
        }
        return payload;
      }

      const upstream = await fetchUpstream(breaker, `${config.mcpUpstreamUrl}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      return reply.code(upstream.status).send(await upstream.json());
    } catch (error) {
      if (config.failMode === "open") {
        const upstream = await fetch(`${config.mcpUpstreamUrl}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });
        return reply.code(upstream.status).send(await upstream.json());
      }
      return reply.code(503).send({
        jsonrpc: "2.0",
        id: body.id ?? null,
        error: {
          code: -32000,
          message: "fail_closed",
          data: error instanceof Error ? error.message : "mcp_proxy_failed",
        },
      });
    }
  });

  app.get("/mcp", async (request, reply) => {
    const identity = resolveIdentity(config, request, reply);
    if (identity === undefined) {
      return;
    }
    identityByRequest.set(request, identity);
    reply.hijack();
    reply.raw.writeHead(200, {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache",
      connection: "keep-alive",
      "x-cordon-session-id": identity.sessionToken,
    });
    reply.raw.write("event: endpoint\ndata: /mcp\n\n");
    reply.raw.end();
  });

  return app;
}

function lowSafe(): "low" {
  return "low";
}
