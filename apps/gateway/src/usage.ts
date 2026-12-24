export interface TokenUsage {
  readonly tokens: number;
  readonly usd: number;
}

function asNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

export function estimateTokensFromText(text: string): number {
  return Math.max(1, Math.ceil(text.length / 4));
}

export function usageFromUnknown(payload: unknown, usdPer1kTokens: number): TokenUsage | undefined {
  if (typeof payload !== "object" || payload === null) {
    return undefined;
  }
  const usage = (payload as { usage?: Record<string, unknown> }).usage;
  if (usage === undefined) {
    return undefined;
  }
  const total =
    asNumber(usage.total_tokens) ??
    ((asNumber(usage.prompt_tokens) ?? asNumber(usage.input_tokens) ?? 0) +
      (asNumber(usage.completion_tokens) ?? asNumber(usage.output_tokens) ?? 0));
  if (total <= 0) {
    return undefined;
  }
  return {
    tokens: total,
    usd: Number(((total / 1000) * usdPer1kTokens).toFixed(6)),
  };
}

export function estimateRequestUsage(
  body: Record<string, unknown>,
  usdPer1kTokens: number,
): TokenUsage {
  const text = JSON.stringify(body);
  const tokens = estimateTokensFromText(text);
  return {
    tokens,
    usd: Number(((tokens / 1000) * usdPer1kTokens).toFixed(6)),
  };
}
