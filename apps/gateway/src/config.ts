import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export type FailMode = "closed" | "open";

export interface GatewayConfig {
  readonly host: string;
  readonly port: number;
  readonly upstreamUrl: string;
  readonly mcpUpstreamUrl: string;
  readonly controlPlaneUrl: string;
  readonly internalToken: string;
  readonly operatorToken: string;
  readonly clientApiKey: string;
  readonly sessionSecret: Buffer;
  readonly corsOrigins: readonly string[];
  readonly policyPath: string;
  readonly policyPublicKeyPath: string | undefined;
  readonly policySignaturePath: string | undefined;
  readonly allowUnsignedPolicy: boolean;
  readonly vaultKey: Buffer;
  readonly canarySecret: Buffer;
  readonly redisUrl: string | undefined;
  readonly failMode: FailMode;
  readonly mcpServerId: string;
  readonly hitlTimeoutMs: number;
  readonly usdPer1kTokens: number;
  readonly upstreamApiKey: string;
}

function workspaceRoot(): string {
  const starts = [
    process.env.INIT_CWD,
    process.cwd(),
    dirname(fileURLToPath(import.meta.url)),
  ].filter((value): value is string => value !== undefined);
  for (const start of starts) {
    let current = start;
    for (let i = 0; i < 6; i += 1) {
      if (existsSync(resolve(current, "policies/default.yaml"))) {
        return current;
      }
      current = resolve(current, "..");
    }
  }
  return process.cwd();
}

function decodeKey(raw: string | undefined, fallback: Buffer): Buffer {
  if (raw === undefined || raw.length === 0) {
    return fallback;
  }
  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    return Buffer.from(raw, "hex");
  }
  const decoded = Buffer.from(raw, "base64");
  if (decoded.length === 32) {
    return decoded;
  }
  return fallback;
}

export function loadGatewayConfig(env: NodeJS.ProcessEnv = process.env): GatewayConfig {
  const root = workspaceRoot();
  return {
    host: env.CORDON_GATEWAY_HOST ?? "0.0.0.0",
    port: Number.parseInt(env.CORDON_GATEWAY_PORT ?? "8080", 10),
    upstreamUrl: env.CORDON_UPSTREAM_URL ?? "http://127.0.0.1:8081",
    mcpUpstreamUrl: env.CORDON_MCP_UPSTREAM_URL ?? env.CORDON_UPSTREAM_URL ?? "http://127.0.0.1:8081",
    controlPlaneUrl: env.CORDON_CONTROL_PLANE_URL ?? "http://127.0.0.1:8082",
    internalToken: env.CORDON_INTERNAL_TOKEN ?? "cordon-local-internal",
    operatorToken: env.CORDON_OPERATOR_TOKEN ?? "cordon-local-operator",
    clientApiKey: env.CORDON_CLIENT_API_KEY ?? "cordon-local-client",
    sessionSecret: decodeKey(env.CORDON_SESSION_SECRET, Buffer.alloc(32, 17)),
    corsOrigins: (env.CORDON_CORS_ORIGINS ?? "http://127.0.0.1:3000,http://localhost:3000")
      .split(",")
      .map((item) => item.trim())
      .filter((item) => item.length > 0),
    policyPath: env.CORDON_POLICY_PATH ?? resolve(root, "policies/default.yaml"),
    policyPublicKeyPath: env.CORDON_POLICY_PUBLIC_KEY,
    policySignaturePath: env.CORDON_POLICY_SIGNATURE,
    allowUnsignedPolicy: env.CORDON_ALLOW_UNSIGNED_POLICY === "true",
    vaultKey: decodeKey(env.CORDON_VAULT_KEY, Buffer.alloc(32, 11)),
    canarySecret: decodeKey(env.CORDON_CANARY_SECRET, Buffer.alloc(32, 13)),
    redisUrl: env.CORDON_REDIS_URL,
    failMode: env.CORDON_FAIL_MODE === "open" ? "open" : "closed",
    mcpServerId: env.CORDON_MCP_SERVER_ID ?? "default-mcp",
    hitlTimeoutMs: Number.parseInt(env.CORDON_HITL_TIMEOUT_MS ?? "55000", 10),
    usdPer1kTokens: Number.parseFloat(env.CORDON_USD_PER_1K_TOKENS ?? "0.002"),
    upstreamApiKey: env.CORDON_UPSTREAM_API_KEY ?? "",
  };
}

export function readPolicyYaml(path: string): string {
  return readFileSync(path, "utf8");
}
