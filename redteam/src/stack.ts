import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { buildControlPlane } from "@cordon/control-plane/server";
import { loadGatewayConfig } from "@cordon/gateway/config";
import { buildGateway } from "@cordon/gateway/server";
import { buildMockUpstream } from "@cordon/mock-upstream/server";

export interface Listening {
  readonly url: string;
  close(): Promise<void>;
}

export interface RedteamStack {
  readonly mock: Listening;
  readonly control: Listening;
  gateway: Listening;
  readonly budgetGateway: Listening;
  readonly rateGateway: Listening;
  restartGateway(): Promise<void>;
  close(): Promise<void>;
}

const ROOT = resolve(fileURLToPath(new URL(".", import.meta.url)), "../..");

async function listen(app: {
  listen: (opts: { port: number; host: string }) => Promise<string>;
  close: () => Promise<void>;
}): Promise<Listening> {
  const url = await app.listen({ port: 0, host: "127.0.0.1" });
  return { url, close: () => app.close() };
}

async function startGateway(params: {
  policyFile: string;
  mockUrl: string;
  controlUrl: string;
}): Promise<Listening> {
  const config = {
    ...loadGatewayConfig({
      CORDON_ALLOW_UNSIGNED_POLICY: "true",
      CORDON_FAIL_MODE: "closed",
    }),
    policyPath: resolve(ROOT, "policies", params.policyFile),
    upstreamUrl: params.mockUrl,
    mcpUpstreamUrl: params.mockUrl,
    controlPlaneUrl: params.controlUrl,
    internalToken: "redteam-token",
    host: "127.0.0.1",
    port: 0,
    redisUrl: undefined,
  };
  return listen(await buildGateway(config));
}

export async function startStack(policyFile = "redteam.yaml"): Promise<RedteamStack> {
  const mock = await listen(await buildMockUpstream());
  const controlRuntime = await buildControlPlane({
    host: "127.0.0.1",
    port: 0,
    databaseUrl: undefined,
    internalToken: "redteam-token",
    operatorToken: "cordon-local-operator",
    corsOrigins: ["http://127.0.0.1:3000"],
    webhookUrl: undefined,
    webhookSecret: undefined,
  });
  const control = await listen(controlRuntime.app);
  let gateway = await startGateway({
    policyFile,
    mockUrl: mock.url,
    controlUrl: control.url,
  });
  const budgetGateway = await startGateway({
    policyFile: "redteam-budget.yaml",
    mockUrl: mock.url,
    controlUrl: control.url,
  });
  const rateGateway = await startGateway({
    policyFile: "redteam-rate.yaml",
    mockUrl: mock.url,
    controlUrl: control.url,
  });
  return {
    mock,
    control,
    get gateway() {
      return gateway;
    },
    budgetGateway,
    rateGateway,
    async restartGateway() {
      await gateway.close();
      gateway = await startGateway({
        policyFile,
        mockUrl: mock.url,
        controlUrl: control.url,
      });
    },
    async close() {
      await rateGateway.close();
      await budgetGateway.close();
      await gateway.close();
      await control.close();
      await mock.close();
    },
  };
}

export async function startBenchStack(): Promise<{
  mock: Listening;
  control: Listening;
  gateway: Listening;
  close(): Promise<void>;
}> {
  const mock = await listen(await buildMockUpstream());
  const controlRuntime = await buildControlPlane({
    host: "127.0.0.1",
    port: 0,
    databaseUrl: undefined,
    internalToken: "redteam-token",
    operatorToken: "cordon-local-operator",
    corsOrigins: ["http://127.0.0.1:3000"],
    webhookUrl: undefined,
    webhookSecret: undefined,
  });
  const control = await listen(controlRuntime.app);
  const gateway = await startGateway({
    policyFile: "redteam-bench.yaml",
    mockUrl: mock.url,
    controlUrl: control.url,
  });
  return {
    mock,
    control,
    gateway,
    async close() {
      await gateway.close();
      await control.close();
      await mock.close();
    },
  };
}
