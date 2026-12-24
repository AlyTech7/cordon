import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";

import type { FastifyReply, FastifyRequest } from "fastify";

import type { GatewayConfig } from "./config.js";

export interface RequestIdentity {
  readonly agentId: string;
  readonly sessionId: string;
  readonly sessionToken: string;
  readonly apiKeyId: string;
}

function digest(value: string): Buffer {
  return createHash("sha256").update(value).digest();
}

export function safeEqual(left: string, right: string): boolean {
  return timingSafeEqual(digest(left), digest(right));
}

export function apiKeyId(apiKey: string): string {
  return createHash("sha256").update(apiKey).digest("hex").slice(0, 16);
}

export function extractClientKey(request: FastifyRequest): string | undefined {
  const header = request.headers.authorization;
  if (typeof header === "string" && header.toLowerCase().startsWith("bearer ")) {
    return header.slice(7).trim();
  }
  const apiKey = request.headers["x-cordon-api-key"];
  return typeof apiKey === "string" && apiKey.length > 0 ? apiKey : undefined;
}

export function requireClient(
  config: GatewayConfig,
  request: FastifyRequest,
  reply: FastifyReply,
): string | undefined {
  const presented = extractClientKey(request);
  if (presented === undefined || !safeEqual(presented, config.clientApiKey)) {
    void reply.code(401).send({ error: "unauthorized", reason: "CLIENT_API_KEY_REQUIRED" });
    return undefined;
  }
  return presented;
}

export function requireOperator(
  config: GatewayConfig,
  request: FastifyRequest,
  reply: FastifyReply,
): boolean {
  const header = request.headers["x-cordon-operator-token"];
  if (typeof header !== "string" || !safeEqual(header, config.operatorToken)) {
    void reply.code(401).send({ error: "unauthorized", reason: "OPERATOR_TOKEN_REQUIRED" });
    return false;
  }
  return true;
}

export function signSession(sessionId: string, secret: Buffer): string {
  const mac = createHmac("sha256", secret).update(sessionId).digest("hex").slice(0, 32);
  return `${sessionId}.${mac}`;
}

export function verifySessionToken(token: string, secret: Buffer): string | undefined {
  const split = token.lastIndexOf(".");
  if (split <= 0) {
    return undefined;
  }
  const sessionId = token.slice(0, split);
  const mac = token.slice(split + 1);
  const expected = createHmac("sha256", secret).update(sessionId).digest("hex").slice(0, 32);
  if (!safeEqual(mac, expected)) {
    return undefined;
  }
  return sessionId;
}

export function resolveIdentity(
  config: GatewayConfig,
  request: FastifyRequest,
  reply: FastifyReply,
): RequestIdentity | undefined {
  const apiKey = requireClient(config, request, reply);
  if (apiKey === undefined) {
    return undefined;
  }
  const keyId = apiKeyId(apiKey);
  const presented = request.headers["x-cordon-session-id"];
  let sessionId: string;
  if (typeof presented === "string" && presented.length > 0) {
    const verified = verifySessionToken(presented, config.sessionSecret);
    if (verified === undefined || !verified.startsWith(`${keyId}.`)) {
      void reply.code(401).send({ error: "unauthorized", reason: "INVALID_SESSION_TOKEN" });
      return undefined;
    }
    sessionId = verified;
  } else {
    sessionId = `${keyId}.${randomUUID()}`;
  }
  return {
    apiKeyId: keyId,
    agentId: keyId,
    sessionId,
    sessionToken: signSession(sessionId, config.sessionSecret),
  };
}

export function applyCors(
  config: GatewayConfig,
  request: FastifyRequest,
  reply: FastifyReply,
): boolean {
  const origin = request.headers.origin;
  if (typeof origin === "string" && config.corsOrigins.includes(origin)) {
    reply.header("access-control-allow-origin", origin);
    reply.header("vary", "Origin");
  }
  reply.header(
    "access-control-allow-headers",
    "authorization,content-type,x-cordon-api-key,x-cordon-operator-token,x-cordon-session-id,x-cordon-rehydrate",
  );
  reply.header("access-control-allow-methods", "GET,POST,OPTIONS");
  reply.header("access-control-expose-headers", "x-cordon-session-id");
  if (request.method === "OPTIONS") {
    void reply.code(204).send();
    return true;
  }
  return false;
}

export function upstreamAuthorization(config: GatewayConfig, request: FastifyRequest): string {
  if (config.upstreamApiKey.length > 0) {
    return `Bearer ${config.upstreamApiKey}`;
  }
  const header = request.headers.authorization;
  if (typeof header === "string" && header.toLowerCase().startsWith("bearer ")) {
    const presented = header.slice(7).trim();
    if (safeEqual(presented, config.clientApiKey)) {
      return "";
    }
    return header;
  }
  return "";
}
