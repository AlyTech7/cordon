import client from "prom-client";

export interface MetricsRegistry {
  readonly register: client.Registry;
  observeInspection(durationMs: number): void;
  incDecision(decision: string, owasp: string): void;
  incTaintEscalation(): void;
  incRugPull(): void;
  incWouldBlock(): void;
  addTokens(count: number): void;
  addCost(usd: number): void;
}

export function createMetricsRegistry(): MetricsRegistry {
  const register = new client.Registry();
  client.collectDefaultMetrics({ register });

  const inspection = new client.Histogram({
    name: "cordon_inspection_latency_ms",
    help: "Gateway inspection latency in milliseconds",
    buckets: [1, 2, 5, 10, 25, 50, 100, 250, 500, 1000],
    registers: [register],
  });
  const decisions = new client.Counter({
    name: "cordon_decisions_total",
    help: "Decisions by type and OWASP LLM tag",
    labelNames: ["decision", "owasp"],
    registers: [register],
  });
  const taint = new client.Counter({
    name: "cordon_taint_escalations_total",
    help: "Session taint escalations that triggered policy",
    registers: [register],
  });
  const rugPull = new client.Counter({
    name: "cordon_mcp_rug_pull_total",
    help: "MCP rug-pull detections",
    registers: [register],
  });
  const wouldBlock = new client.Counter({
    name: "cordon_shadow_would_block_total",
    help: "Shadow-mode WOULD_BLOCK decisions",
    registers: [register],
  });
  const tokens = new client.Counter({
    name: "cordon_tokens_total",
    help: "Tokens observed by the gateway",
    registers: [register],
  });
  const cost = new client.Counter({
    name: "cordon_cost_usd_total",
    help: "Estimated USD cost observed by the gateway",
    registers: [register],
  });

  return {
    register,
    observeInspection(durationMs) {
      inspection.observe(durationMs);
    },
    incDecision(decision, owasp) {
      decisions.inc({ decision, owasp });
    },
    incTaintEscalation() {
      taint.inc();
    },
    incRugPull() {
      rugPull.inc();
    },
    incWouldBlock() {
      wouldBlock.inc();
    },
    addTokens(count) {
      tokens.inc(count);
    },
    addCost(usd) {
      cost.inc(usd);
    },
  };
}
