export interface RateLimitResult {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly retryAfterMs: number;
}

export class SlidingWindowRateLimiter {
  private readonly hits = new Map<string, number[]>();

  allow(key: string, limit: number, windowMs: number, nowMs: number = Date.now()): RateLimitResult {
    const windowStart = nowMs - windowMs;
    const existing = (this.hits.get(key) ?? []).filter((ts) => ts > windowStart);
    if (existing.length >= limit) {
      const oldest = existing[0] ?? nowMs;
      this.hits.set(key, existing);
      return {
        allowed: false,
        remaining: 0,
        retryAfterMs: Math.max(0, oldest + windowMs - nowMs),
      };
    }
    existing.push(nowMs);
    this.hits.set(key, existing);
    return {
      allowed: true,
      remaining: Math.max(0, limit - existing.length),
      retryAfterMs: 0,
    };
  }
}

export interface BudgetSnapshot {
  readonly tokensUsed: number;
  readonly usdUsed: number;
  readonly dayKey: string;
}

export interface BudgetConsumeResult {
  readonly allowed: boolean;
  readonly reason?: "TOKEN_BUDGET_EXCEEDED" | "USD_BUDGET_EXCEEDED";
  readonly snapshot: BudgetSnapshot;
}

export class TokenBudgetTracker {
  private readonly usage = new Map<string, BudgetSnapshot>();

  consume(params: {
    readonly agentId: string;
    readonly tokens: number;
    readonly usd: number;
    readonly maxTokensPerDay: number;
    readonly maxUsdPerDay: number;
    readonly now?: Date;
  }): BudgetConsumeResult {
    const now = params.now ?? new Date();
    const dayKey = now.toISOString().slice(0, 10);
    const mapKey = `${params.agentId}:${dayKey}`;
    const current = this.usage.get(mapKey) ?? {
      tokensUsed: 0,
      usdUsed: 0,
      dayKey,
    };
    const next: BudgetSnapshot = {
      tokensUsed: current.tokensUsed + params.tokens,
      usdUsed: Number((current.usdUsed + params.usd).toFixed(6)),
      dayKey,
    };
    if (next.tokensUsed > params.maxTokensPerDay) {
      return {
        allowed: false,
        reason: "TOKEN_BUDGET_EXCEEDED",
        snapshot: current,
      };
    }
    if (next.usdUsed > params.maxUsdPerDay) {
      return {
        allowed: false,
        reason: "USD_BUDGET_EXCEEDED",
        snapshot: current,
      };
    }
    this.usage.set(mapKey, next);
    return { allowed: true, snapshot: next };
  }

  wouldExceed(params: {
    readonly agentId: string;
    readonly tokens: number;
    readonly usd: number;
    readonly maxTokensPerDay: number;
    readonly maxUsdPerDay: number;
    readonly now?: Date;
  }): BudgetConsumeResult {
    const now = params.now ?? new Date();
    const dayKey = now.toISOString().slice(0, 10);
    const mapKey = `${params.agentId}:${dayKey}`;
    const current = this.usage.get(mapKey) ?? {
      tokensUsed: 0,
      usdUsed: 0,
      dayKey,
    };
    if (current.tokensUsed + params.tokens > params.maxTokensPerDay) {
      return {
        allowed: false,
        reason: "TOKEN_BUDGET_EXCEEDED",
        snapshot: current,
      };
    }
    if (current.usdUsed + params.usd > params.maxUsdPerDay) {
      return {
        allowed: false,
        reason: "USD_BUDGET_EXCEEDED",
        snapshot: current,
      };
    }
    return { allowed: true, snapshot: current };
  }
}
