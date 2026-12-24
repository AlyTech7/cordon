import type { EncryptedRecord, TokenStore } from "@cordon/vault";
import type { McpPinStore, McpToolPin, SessionTaintState, TaintStore } from "@cordon/engine";
import type { Redis } from "ioredis";

export class RedisTokenStore implements TokenStore {
  constructor(private readonly redis: Redis) {}

  async put(key: string, record: EncryptedRecord): Promise<void> {
    const ttlMs = Math.max(1, record.expiresAtMs - Date.now());
    await this.redis.set(key, JSON.stringify(record), "PX", ttlMs);
  }

  async get(key: string): Promise<EncryptedRecord | undefined> {
    const raw = await this.redis.get(key);
    if (raw === null) {
      return undefined;
    }
    return JSON.parse(raw) as EncryptedRecord;
  }

  async delete(key: string): Promise<void> {
    await this.redis.del(key);
  }

  async keys(): Promise<readonly string[]> {
    const found: string[] = [];
    let cursor = "0";
    do {
      const [next, keys] = await this.redis.scan(cursor, "MATCH", "cordon:vault:*", "COUNT", 100);
      cursor = next;
      found.push(...keys);
    } while (cursor !== "0");
    return found;
  }
}

export class RedisTaintStore implements TaintStore {
  constructor(private readonly redis: Redis) {}

  private key(sessionId: string): string {
    return `cordon:taint:${sessionId}`;
  }

  async get(sessionId: string): Promise<SessionTaintState | undefined> {
    const raw = await this.redis.get(this.key(sessionId));
    if (raw === null) {
      return undefined;
    }
    return JSON.parse(raw) as SessionTaintState;
  }

  async put(state: SessionTaintState): Promise<void> {
    await this.redis.set(this.key(state.sessionId), JSON.stringify(state), "EX", 60 * 60 * 6);
  }

  async delete(sessionId: string): Promise<void> {
    await this.redis.del(this.key(sessionId));
  }
}

export class RedisMcpPinStore implements McpPinStore {
  constructor(private readonly redis: Redis) {}

  private key(serverId: string, toolName: string): string {
    return `cordon:mcp:${serverId}:${toolName}`;
  }

  async get(serverId: string, toolName: string): Promise<McpToolPin | undefined> {
    const raw = await this.redis.get(this.key(serverId, toolName));
    if (raw === null) {
      return undefined;
    }
    return JSON.parse(raw) as McpToolPin;
  }

  async put(pin: McpToolPin): Promise<void> {
    await this.redis.set(this.key(pin.serverId, pin.toolName), JSON.stringify(pin));
    await this.redis.sadd("cordon:mcp:index", this.key(pin.serverId, pin.toolName));
  }

  async list(serverId?: string): Promise<readonly McpToolPin[]> {
    const keys = await this.redis.smembers("cordon:mcp:index");
    const pins: McpToolPin[] = [];
    for (const key of keys) {
      const raw = await this.redis.get(key);
      if (raw === null) {
        continue;
      }
      const pin = JSON.parse(raw) as McpToolPin;
      if (serverId === undefined || pin.serverId === serverId) {
        pins.push(pin);
      }
    }
    return pins;
  }

  async delete(serverId: string, toolName: string): Promise<void> {
    const key = this.key(serverId, toolName);
    await this.redis.del(key);
    await this.redis.srem("cordon:mcp:index", key);
  }
}

export class RedisRateLimiter {
  constructor(private readonly redis: Redis) {}

  async allow(key: string, limit: number, windowMs: number): Promise<boolean> {
    const now = Date.now();
    const redisKey = `cordon:rl:${key}`;
    const pipeline = this.redis.multi();
    pipeline.zremrangebyscore(redisKey, 0, now - windowMs);
    pipeline.zadd(redisKey, now, `${now}:${Math.random()}`);
    pipeline.zcard(redisKey);
    pipeline.pexpire(redisKey, windowMs);
    const results = await pipeline.exec();
    const count = Number(results?.[2]?.[1] ?? 0);
    return count <= limit;
  }
}

export class RedisBudgetTracker {
  constructor(private readonly redis: Redis) {}

  async consume(params: {
    agentId: string;
    tokens: number;
    usd: number;
    maxTokensPerDay: number;
    maxUsdPerDay: number;
  }): Promise<{ allowed: boolean; reason?: string }> {
    const day = new Date().toISOString().slice(0, 10);
    const tokenKey = `cordon:budget:tokens:${params.agentId}:${day}`;
    const usdKey = `cordon:budget:usd:${params.agentId}:${day}`;
    const tokens = await this.redis.incrby(tokenKey, params.tokens);
    const usd = Number.parseFloat(await this.redis.incrbyfloat(usdKey, params.usd));
    await this.redis.expire(tokenKey, 60 * 60 * 48);
    await this.redis.expire(usdKey, 60 * 60 * 48);
    if (tokens > params.maxTokensPerDay) {
      return { allowed: false, reason: "TOKEN_BUDGET_EXCEEDED" };
    }
    if (usd > params.maxUsdPerDay) {
      return { allowed: false, reason: "USD_BUDGET_EXCEEDED" };
    }
    return { allowed: true };
  }

  async wouldExceed(params: {
    agentId: string;
    tokens: number;
    usd: number;
    maxTokensPerDay: number;
    maxUsdPerDay: number;
  }): Promise<{ allowed: boolean; reason?: string }> {
    const day = new Date().toISOString().slice(0, 10);
    const tokenKey = `cordon:budget:tokens:${params.agentId}:${day}`;
    const usdKey = `cordon:budget:usd:${params.agentId}:${day}`;
    const tokens = Number.parseInt((await this.redis.get(tokenKey)) ?? "0", 10);
    const usd = Number.parseFloat((await this.redis.get(usdKey)) ?? "0");
    if (tokens + params.tokens > params.maxTokensPerDay) {
      return { allowed: false, reason: "TOKEN_BUDGET_EXCEEDED" };
    }
    if (usd + params.usd > params.maxUsdPerDay) {
      return { allowed: false, reason: "USD_BUDGET_EXCEEDED" };
    }
    return { allowed: true };
  }
}
