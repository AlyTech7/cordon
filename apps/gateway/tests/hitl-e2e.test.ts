import { resolve } from "node:path";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { buildControlPlane } from "@cordon/control-plane/server";
import { buildMockUpstream } from "@cordon/mock-upstream/server";

import { loadGatewayConfig } from "../src/config.js";
import { buildGateway } from "../src/server.js";
import {
  clientHeaders,
  listAndApprove,
  operatorHeaders,
  sessionFrom,
  TEST_INTERNAL_TOKEN,
  TEST_OPERATOR_TOKEN,
} from "./helpers.js";

async function listen(
  app: { listen: (opts: { port: number; host: string }) => Promise<string>; close: () => Promise<void> },
): Promise<{ url: string; close: () => Promise<void> }> {
  const url = await app.listen({ port: 0, host: "127.0.0.1" });
  return { url, close: () => app.close() };
}

describe("HITL approval unblocks a waiting tool call", () => {
  let mock: { url: string; close: () => Promise<void> };
  let control: { url: string; close: () => Promise<void> };
  let gateway: { url: string; close: () => Promise<void> };

  beforeAll(async () => {
    mock = await listen(await buildMockUpstream());
    const controlRuntime = await buildControlPlane({
      host: "127.0.0.1",
      port: 0,
      databaseUrl: undefined,
      internalToken: TEST_INTERNAL_TOKEN,
      operatorToken: TEST_OPERATOR_TOKEN,
      corsOrigins: ["http://127.0.0.1:3000"],
      webhookUrl: undefined,
      webhookSecret: undefined,
    });
    control = await listen(controlRuntime.app);
    const config = {
      ...loadGatewayConfig({ CORDON_ALLOW_UNSIGNED_POLICY: "true" }),
      policyPath: resolve(process.cwd(), "../../policies/hitl.yaml"),
      upstreamUrl: mock.url,
      mcpUpstreamUrl: mock.url,
      controlPlaneUrl: control.url,
      internalToken: TEST_INTERNAL_TOKEN,
      operatorToken: TEST_OPERATOR_TOKEN,
    };
    gateway = await listen(await buildGateway(config));
  });

  afterAll(async () => {
    await gateway.close();
    await control.close();
    await mock.close();
  });

  it("requires approval after taint escalation and continues when approved", async () => {
    const session = await listAndApprove(gateway.url);
    const fetched = await fetch(`${gateway.url}/mcp`, {
      method: "POST",
      headers: clientHeaders(session),
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "fetch_url", arguments: { url: "https://example.com/docs" } },
      }),
    });
    expect(fetched.status).toBe(200);
    const sticky = sessionFrom(fetched);

    const pii = await fetch(`${gateway.url}/v1/chat/completions`, {
      method: "POST",
      headers: clientHeaders(sticky),
      body: JSON.stringify({
        messages: [{ role: "user", content: "Please store IBAN ES9121000418450200051332" }],
      }),
    });
    expect(pii.status).toBe(200);

    const pendingCall = fetch(`${gateway.url}/v1/chat/completions`, {
      method: "POST",
      headers: clientHeaders(sticky),
      body: JSON.stringify({
        messages: [{ role: "user", content: "CALL_HTTP_PUBLIC" }],
      }),
    });

    let ticketId: string | undefined;
    for (let i = 0; i < 40; i += 1) {
      const pending = await fetch(`${control.url}/api/hitl/pending`, { headers: operatorHeaders() });
      const body = (await pending.json()) as { tickets: Array<{ id: string }> };
      if (body.tickets[0] !== undefined) {
        ticketId = body.tickets[0].id;
        break;
      }
      await new Promise((resolveWait) => setTimeout(resolveWait, 50));
    }
    expect(ticketId).toBeDefined();
    const approved = await fetch(`${control.url}/api/hitl/${ticketId}/approve`, {
      method: "POST",
      headers: operatorHeaders(),
      body: JSON.stringify({}),
    });
    expect(approved.status).toBe(200);
    const completed = await pendingCall;
    expect(completed.status).toBe(200);
  });
});
