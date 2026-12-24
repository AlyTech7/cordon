import {
  CordonEngine,
  McpTrustRegistry,
  MemoryMcpPinStore,
  MemoryTaintStore,
  TaintTracker,
} from "@cordon/engine";
import { MemoryTokenStore, TokenVault, type TokenStore } from "@cordon/vault";
import { Redis } from "ioredis";

import type { GatewayConfig } from "./config.js";
import { HttpControlClient, type ControlClient } from "./control-client.js";
import { loadCompiledPolicy } from "./policy.js";
import {
  RedisBudgetTracker,
  RedisMcpPinStore,
  RedisRateLimiter,
  RedisTaintStore,
  RedisTokenStore,
} from "./stores/redis.js";

export interface GatewayRuntime {
  readonly engine: CordonEngine;
  readonly control: ControlClient;
  readonly redisRateLimiter: RedisRateLimiter | undefined;
  readonly redisBudgets: RedisBudgetTracker | undefined;
  readonly redis: Redis | undefined;
}

export async function createGatewayRuntime(
  config: GatewayConfig,
  control?: ControlClient,
): Promise<GatewayRuntime> {
  const policy = loadCompiledPolicy(config);
  let redis: Redis | undefined;
  let vaultStore: TokenStore = new MemoryTokenStore();
  let taintStore: MemoryTaintStore | RedisTaintStore = new MemoryTaintStore();
  let pinStore: MemoryMcpPinStore | RedisMcpPinStore = new MemoryMcpPinStore();
  let redisRateLimiter: RedisRateLimiter | undefined;
  let redisBudgets: RedisBudgetTracker | undefined;

  if (config.redisUrl !== undefined && config.redisUrl.length > 0) {
    redis = new Redis(config.redisUrl, { maxRetriesPerRequest: 2, lazyConnect: true });
    await redis.connect();
    vaultStore = new RedisTokenStore(redis);
    taintStore = new RedisTaintStore(redis);
    pinStore = new RedisMcpPinStore(redis);
    redisRateLimiter = new RedisRateLimiter(redis);
    redisBudgets = new RedisBudgetTracker(redis);
  }

  const vault = new TokenVault({
    key: config.vaultKey,
    store: vaultStore,
  });
  const engine = new CordonEngine({
    policy,
    vault,
    canarySecret: config.canarySecret,
    taint: new TaintTracker(taintStore),
    mcp: new McpTrustRegistry(pinStore),
  });

  return {
    engine,
    control: control ?? new HttpControlClient(config.controlPlaneUrl, config.internalToken),
    redisRateLimiter,
    redisBudgets,
    redis,
  };
}
