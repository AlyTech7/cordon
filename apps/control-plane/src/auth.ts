import { createHash, timingSafeEqual } from "node:crypto";

import type { FastifyReply, FastifyRequest } from "fastify";

import type { ControlPlaneConfig } from "./config.js";

function digest(value: string): Buffer {
  return createHash("sha256").update(value).digest();
}

export function safeEqual(left: string, right: string): boolean {
  return timingSafeEqual(digest(left), digest(right));
}

export function requireInternal(
  config: ControlPlaneConfig,
  request: FastifyRequest,
  reply: FastifyReply,
): boolean {
  const header = request.headers["x-cordon-internal-token"];
  if (typeof header !== "string" || !safeEqual(header, config.internalToken)) {
    void reply.code(401).send({ error: "unauthorized" });
    return false;
  }
  return true;
}

export function requireOperator(
  config: ControlPlaneConfig,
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

function bearerToken(request: FastifyRequest): string | undefined {
  const header = request.headers.authorization;
  if (typeof header === "string" && header.toLowerCase().startsWith("bearer ")) {
    return header.slice(7).trim();
  }
  return undefined;
}

export function requireInternalOrOperator(
  config: ControlPlaneConfig,
  request: FastifyRequest,
  reply: FastifyReply,
): boolean {
  const internal = request.headers["x-cordon-internal-token"];
  const operator = request.headers["x-cordon-operator-token"];
  const bearer = bearerToken(request);
  if (typeof internal === "string" && safeEqual(internal, config.internalToken)) {
    return true;
  }
  if (typeof operator === "string" && safeEqual(operator, config.operatorToken)) {
    return true;
  }
  if (bearer !== undefined && safeEqual(bearer, config.operatorToken)) {
    return true;
  }
  void reply.code(401).send({ error: "unauthorized" });
  return false;
}

export function applyCors(
  config: ControlPlaneConfig,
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
    "content-type,x-cordon-internal-token,x-cordon-operator-token",
  );
  reply.header("access-control-allow-methods", "GET,POST,OPTIONS");
  if (request.method === "OPTIONS") {
    void reply.code(204).send();
    return true;
  }
  return false;
}
