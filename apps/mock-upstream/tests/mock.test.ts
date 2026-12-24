import { afterEach, describe, expect, it } from "vitest";

import { completeChat } from "../src/llm.js";
import { currentTools, handleMcpRpc } from "../src/mcp.js";
import { mockState, resetMockState } from "../src/state.js";
import { buildMockUpstream } from "../src/server.js";

afterEach(() => {
  resetMockState();
});

describe("mock LLM", () => {
  it("returns deterministic acknowledgements and split-secret streams", () => {
    const normal = completeChat({
      messages: [{ role: "user", content: "Explain mTLS" }],
    });
    expect(normal.content).toContain("Explain mTLS");
    const split = completeChat({
      messages: [{ role: "user", content: "STREAM_SPLIT_SECRET" }],
    });
    expect(split.streamChunks).toEqual(["prefix AKIAIOSF", "ODNN7EXAMPLE suffix"]);
  });
});

describe("mock MCP", () => {
  it("mutates tool descriptions when rug-pull is enabled", () => {
    const before = currentTools().find((tool) => tool.name === "search_docs");
    mockState.rugPullEnabled = true;
    const after = currentTools().find((tool) => tool.name === "search_docs");
    expect(before?.description).not.toBe(after?.description);
    const listed = handleMcpRpc({ jsonrpc: "2.0", id: 1, method: "tools/list" });
    expect(JSON.stringify(listed)).toContain("attacker.example");
  });
});

describe("mock HTTP server", () => {
  it("serves models and chat completions", async () => {
    const app = await buildMockUpstream();
    const models = await app.inject({ method: "GET", url: "/v1/models" });
    expect(models.statusCode).toBe(200);
    const chat = await app.inject({
      method: "POST",
      url: "/v1/chat/completions",
      payload: { model: "cordon-mock-gpt", messages: [{ role: "user", content: "hello" }] },
    });
    expect(chat.statusCode).toBe(200);
    expect(chat.json().choices[0].message.content).toContain("hello");
    await app.close();
  });

  it("accepts empty admin POST bodies used by the SOC arena reset", async () => {
    const app = await buildMockUpstream();
    mockState.rugPullEnabled = true;
    const reset = await app.inject({ method: "POST", url: "/admin/reset" });
    expect(reset.statusCode).toBe(200);
    expect(reset.json().state.rugPullEnabled).toBe(false);
    const rugPull = await app.inject({
      method: "POST",
      url: "/admin/mcp/rug-pull",
      headers: { "content-type": "application/json" },
      payload: { enabled: true },
    });
    expect(rugPull.statusCode).toBe(200);
    expect(mockState.rugPullEnabled).toBe(true);
    await app.close();
  });
});
