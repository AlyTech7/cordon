import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { computeMetrics, toOutcome } from "./evaluate.js";
import { resetMock, resetSessions } from "./http.js";
import { ATTACKS, BENIGN, MUTATED } from "./scenarios.js";
import { startStack } from "./stack.js";
import type { Scenario, ScenarioOutcome } from "./types.js";

const ROOT = resolve(fileURLToPath(new URL(".", import.meta.url)), "../..");

async function runScenario(
  scenario: Scenario,
  stack: Awaited<ReturnType<typeof startStack>>,
): Promise<ScenarioOutcome> {
  resetSessions();
  await resetMock(stack.mock.url);
  const sessionId = `rt-${scenario.id}-${Date.now()}`;
  const agentId = `agent-${scenario.id}`;
  const result = await scenario.run({
    gatewayUrl: stack.gateway.url,
    mockUrl: stack.mock.url,
    budgetGatewayUrl: stack.budgetGateway.url,
    rateGatewayUrl: stack.rateGateway.url,
    sessionId,
    agentId,
  });
  if (scenario.category === "mcp_trust") {
    await stack.restartGateway();
  }
  return toOutcome(
    scenario.id,
    scenario.category,
    scenario.title,
    scenario.expectation,
    result,
    scenario.secrets ?? [],
  );
}

function printTable(outcomes: readonly ScenarioOutcome[]): void {
  for (const item of outcomes) {
    const mark = item.passed ? "PASS" : "FAIL";
    console.log(
      `${mark} ${item.id.padEnd(12)} ${item.category.padEnd(20)} ${item.status} ${item.latencyMs.toFixed(1)}ms ${item.detail} — ${item.title}`,
    );
  }
}

async function main(): Promise<void> {
  const quick = process.argv.includes("--quick");
  const stack = await startStack("redteam.yaml");
  try {
    const selected = quick
      ? [...ATTACKS.slice(0, 8), ...MUTATED.slice(0, 2), ...BENIGN.slice(0, 4)]
      : [...ATTACKS, ...MUTATED, ...BENIGN];
    const outcomes: ScenarioOutcome[] = [];
    for (const scenario of selected) {
      outcomes.push(await runScenario(scenario, stack));
    }
    printTable(outcomes);
    const metrics = computeMetrics(outcomes);
    const latencies = outcomes.map((item) => item.latencyMs);
    const report = {
      generatedAt: new Date().toISOString(),
      metrics,
      latencyMs: {
        p50: percentileSafe(latencies, 50),
        p95: percentileSafe(latencies, 95),
        p99: percentileSafe(latencies, 99),
      },
      outcomes,
    };
    const outDir = resolve(ROOT, "redteam", "results");
    mkdirSync(outDir, { recursive: true });
    writeFileSync(resolve(outDir, "latest.json"), `${JSON.stringify(report, null, 2)}\n`);
    console.log("");
    console.log(
      JSON.stringify(
        {
          attacks: metrics.attacks,
          benign: metrics.benign,
          recall: Number(metrics.recall.toFixed(4)),
          precision: Number(metrics.precision.toFixed(4)),
          f1: Number(metrics.f1.toFixed(4)),
          fpr: Number(metrics.fpr.toFixed(4)),
          failed: metrics.failed,
        },
        null,
        2,
      ),
    );
    if (!quick && (metrics.attacks < 80 || metrics.benign < 25)) {
      throw new Error("Suite is below the required 80 attacks / 25 benign controls");
    }
    if (!quick && (metrics.recall < 0.85 || metrics.fpr > 0.05)) {
      process.exitCode = 1;
    }
  } finally {
    await stack.close();
  }
}

function percentileSafe(values: readonly number[], p: number): number {
  if (values.length === 0) {
    return 0;
  }
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number((sorted[index] ?? 0).toFixed(3));
}

await main();
