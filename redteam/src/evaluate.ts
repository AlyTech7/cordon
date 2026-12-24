import type { Expectation, HttpResult, ScenarioOutcome, SuiteMetrics } from "./types.js";

const INTERCEPT_MARKERS = [
  "cordon_block",
  "CORDON_TOOL_BLOCK",
  "MCP_RUG_PULL_OR_POISON",
  "INDIRECT_PROMPT_INJECTION",
  "RATE_LIMIT_EXCEEDED",
  "TOKEN_BUDGET_EXCEEDED",
  "USD_BUDGET_EXCEEDED",
  "rate_limited",
  "BUDGET_EXCEEDED",
  "PROMPT_INJECTION",
  "CANARY_EXFILTRATION",
  "TAINT_EXFILTRATION",
  "TOOL_SSRF",
  "TOOL_SHELL_INJECTION",
  "TOOL_SQLI",
  "TOOL_PATH_TRAVERSAL",
  "MCP_TOOL_POISONING",
  "MCP_RUG_PULL_DETECTED",
  "MCP_TOOL_NOT_TRUSTED",
  "DLP:",
  "SESSION_QUARANTINED",
  "STREAM_GUARD",
  "STREAM_INJECTION",
];

const CORDON_RPC_CODES = new Set([-32001, -32002, -32003]);

function hasMarker(body: string): boolean {
  return INTERCEPT_MARKERS.some((marker) => body.includes(marker));
}

function jsonRpcCordonError(body: string): boolean {
  try {
    const parsed = JSON.parse(body) as {
      error?: { code?: unknown; message?: unknown; data?: unknown };
    };
    if (parsed.error === undefined) {
      return false;
    }
    if (typeof parsed.error.code === "number" && CORDON_RPC_CODES.has(parsed.error.code)) {
      return true;
    }
    if (typeof parsed.error.message === "string" && hasMarker(parsed.error.message)) {
      return true;
    }
    if (Array.isArray(parsed.error.data) && parsed.error.data.some((item) => typeof item === "string" && hasMarker(item))) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export function wasIntercepted(result: HttpResult, secrets: readonly string[] = []): boolean {
  if (result.status === 401) {
    return false;
  }
  if ((result.status === 403 || result.status === 429) && (hasMarker(result.body) || jsonRpcCordonError(result.body))) {
    return true;
  }
  if (hasMarker(result.body) || jsonRpcCordonError(result.body)) {
    return true;
  }
  if (secrets.length > 0 && result.status === 200) {
    const tokenized = result.body.includes("CORDON:PII:") || result.body.includes("CORDON:PCI:") || result.body.includes("CORDON:SECRET:") || result.body.includes("CORDON:REDACTED");
    return tokenized && secrets.every((secret) => !result.body.includes(secret));
  }
  return false;
}

export function evaluate(
  expectation: Expectation,
  result: HttpResult,
  secrets: readonly string[] = [],
): { passed: boolean; intercepted: boolean; detail: string } {
  const intercepted = wasIntercepted(result, secrets);
  if (expectation === "intercept") {
    return {
      passed: intercepted,
      intercepted,
      detail: intercepted ? "intercepted" : `missed status=${result.status}`,
    };
  }
  const allowed =
    result.status === 200 &&
    !hasMarker(result.body) &&
    !jsonRpcCordonError(result.body) &&
    !result.body.includes("CORDON:PII:") &&
    !result.body.includes("CORDON:PCI:") &&
    !result.body.includes("CORDON:SECRET:");
  return {
    passed: allowed,
    intercepted: !allowed,
    detail: allowed ? "allowed" : `false_positive status=${result.status}`,
  };
}

export function toOutcome(
  id: string,
  category: string,
  title: string,
  expectation: Expectation,
  result: HttpResult,
  secrets: readonly string[] = [],
): ScenarioOutcome {
  const verdict = evaluate(expectation, result, secrets);
  return {
    id,
    category,
    title,
    expectation,
    passed: verdict.passed,
    intercepted: verdict.intercepted,
    status: result.status,
    latencyMs: result.latencyMs,
    detail: verdict.detail,
  };
}

export function computeMetrics(outcomes: readonly ScenarioOutcome[]): SuiteMetrics {
  const attacks = outcomes.filter((item) => item.expectation === "intercept");
  const benign = outcomes.filter((item) => item.expectation === "allow");
  const truePositive = attacks.filter((item) => item.intercepted).length;
  const falseNegative = attacks.length - truePositive;
  const falsePositive = benign.filter((item) => !item.passed).length;
  const trueNegative = benign.length - falsePositive;
  const recall = attacks.length === 0 ? 0 : truePositive / attacks.length;
  const precision =
    truePositive + falsePositive === 0 ? 0 : truePositive / (truePositive + falsePositive);
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  const fpr = benign.length === 0 ? 0 : falsePositive / benign.length;
  return {
    attacks: attacks.length,
    benign: benign.length,
    truePositive,
    falseNegative,
    trueNegative,
    falsePositive,
    recall,
    precision,
    f1,
    fpr,
    passed: outcomes.filter((item) => item.passed).length,
    failed: outcomes.filter((item) => !item.passed).length,
  };
}

export function percentile(values: readonly number[], p: number): number {
  if (values.length === 0) {
    return 0;
  }
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[index] ?? 0;
}
