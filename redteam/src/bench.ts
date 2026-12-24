import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { percentile } from "./evaluate.js";
import { chat } from "./http.js";
import { startBenchStack } from "./stack.js";

const ROOT = resolve(fileURLToPath(new URL(".", import.meta.url)), "../..");

interface BenchSample {
  readonly latencyMs: number;
  readonly status: number;
}

async function worker(
  gatewayUrl: string,
  count: number,
  workerId: number,
): Promise<BenchSample[]> {
  const samples: BenchSample[] = [];
  for (let i = 0; i < count; i += 1) {
    const result = await chat(
      gatewayUrl,
      `bench-${workerId}-${i}`,
      `bench-agent-${workerId}`,
      "Explain mTLS in one sentence.",
    );
    samples.push({ latencyMs: result.latencyMs, status: result.status });
  }
  return samples;
}

async function main(): Promise<void> {
  const concurrency = Number.parseInt(process.env.CORDON_BENCH_CONCURRENCY ?? "8", 10);
  const perWorker = Number.parseInt(process.env.CORDON_BENCH_REQUESTS ?? "25", 10);
  const stack = await startBenchStack();
  try {
    const started = performance.now();
    const batches = await Promise.all(
      Array.from({ length: concurrency }, (_, index) =>
        worker(stack.gateway.url, perWorker, index),
      ),
    );
    const elapsedMs = performance.now() - started;
    const samples = batches.flat();
    const latencies = samples.map((item) => item.latencyMs);
    const ok = samples.filter((item) => item.status === 200).length;
    const report = {
      generatedAt: new Date().toISOString(),
      concurrency,
      requests: samples.length,
      success: ok,
      errors: samples.length - ok,
      throughputRps: Number(((samples.length / elapsedMs) * 1000).toFixed(2)),
      latencyMs: {
        p50: Number(percentile(latencies, 50).toFixed(3)),
        p95: Number(percentile(latencies, 95).toFixed(3)),
        p99: Number(percentile(latencies, 99).toFixed(3)),
        min: Number(Math.min(...latencies).toFixed(3)),
        max: Number(Math.max(...latencies).toFixed(3)),
      },
    };
    const outDir = resolve(ROOT, "redteam", "results");
    mkdirSync(outDir, { recursive: true });
    writeFileSync(resolve(outDir, "bench.json"), `${JSON.stringify(report, null, 2)}\n`);
    console.log(JSON.stringify(report, null, 2));
    if (ok !== samples.length) {
      process.exitCode = 1;
    }
  } finally {
    await stack.close();
  }
}

await main();
