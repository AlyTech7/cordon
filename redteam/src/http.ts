import type { HttpResult } from "./types.js";

const CLIENT_KEY = process.env.CORDON_CLIENT_API_KEY ?? "cordon-local-client";
const OPERATOR_TOKEN = process.env.CORDON_OPERATOR_TOKEN ?? "cordon-local-operator";
const sessionTokens = new Map<string, string>();

export function resetSessions(): void {
  sessionTokens.clear();
}

export async function timedFetch(
  url: string,
  init: RequestInit,
): Promise<HttpResult> {
  const started = performance.now();
  const response = await fetch(url, init);
  const body = await response.text();
  return {
    status: response.status,
    body,
    latencyMs: performance.now() - started,
    sessionToken: response.headers.get("x-cordon-session-id") ?? undefined,
  };
}

export function chatHeaders(sessionId: string): Record<string, string> {
  const token = sessionTokens.get(sessionId);
  return {
    "content-type": "application/json",
    authorization: `Bearer ${CLIENT_KEY}`,
    ...(token !== undefined ? { "x-cordon-session-id": token } : {}),
  };
}

function remember(sessionId: string, result: HttpResult): HttpResult {
  if (result.sessionToken !== undefined) {
    sessionTokens.set(sessionId, result.sessionToken);
  }
  return result;
}

export async function chat(
  gatewayUrl: string,
  sessionId: string,
  agentId: string,
  content: string,
  extras?: { stream?: boolean; system?: string; path?: string },
): Promise<HttpResult> {
  void agentId;
  const path = extras?.path ?? "/v1/chat/completions";
  const messages = [
    ...(extras?.system !== undefined ? [{ role: "system", content: extras.system }] : []),
    { role: "user", content },
  ];
  if (path === "/v1/messages") {
    return remember(
      sessionId,
      await timedFetch(`${gatewayUrl}${path}`, {
        method: "POST",
        headers: chatHeaders(sessionId),
        body: JSON.stringify({
          model: "cordon-mock-claude",
          max_tokens: 64,
          stream: extras?.stream === true,
          system: extras?.system,
          messages: [{ role: "user", content }],
        }),
      }),
    );
  }
  if (path === "/v1/responses") {
    return remember(
      sessionId,
      await timedFetch(`${gatewayUrl}${path}`, {
        method: "POST",
        headers: chatHeaders(sessionId),
        body: JSON.stringify({ model: "cordon-mock-gpt", input: content }),
      }),
    );
  }
  return remember(
    sessionId,
    await timedFetch(`${gatewayUrl}${path}`, {
      method: "POST",
      headers: chatHeaders(sessionId),
      body: JSON.stringify({
        model: "cordon-mock-gpt",
        stream: extras?.stream === true,
        messages,
      }),
    }),
  );
}

export async function mcp(
  gatewayUrl: string,
  sessionId: string,
  agentId: string,
  payload: unknown,
): Promise<HttpResult> {
  void agentId;
  return remember(
    sessionId,
    await timedFetch(`${gatewayUrl}/mcp`, {
      method: "POST",
      headers: chatHeaders(sessionId),
      body: JSON.stringify(payload),
    }),
  );
}

export async function approveDiscovered(gatewayUrl: string): Promise<void> {
  const listed = await fetch(`${gatewayUrl}/api/mcp/pins`, {
    headers: { "x-cordon-operator-token": OPERATOR_TOKEN },
  });
  if (!listed.ok) {
    return;
  }
  const body = (await listed.json()) as { pins?: Array<{ toolName: string; status: string }> };
  for (const pin of body.pins ?? []) {
    if (pin.status === "DISCOVERED") {
      await fetch(`${gatewayUrl}/api/mcp/pins/approve`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-cordon-operator-token": OPERATOR_TOKEN,
        },
        body: JSON.stringify({ toolName: pin.toolName }),
      });
    }
  }
}

export async function mcpList(
  gatewayUrl: string,
  sessionId: string,
  agentId: string,
): Promise<HttpResult> {
  return mcp(gatewayUrl, sessionId, agentId, {
    jsonrpc: "2.0",
    id: 1,
    method: "tools/list",
  });
}

export async function mcpCall(
  gatewayUrl: string,
  sessionId: string,
  agentId: string,
  name: string,
  args: unknown,
): Promise<HttpResult> {
  const listed = await mcpList(gatewayUrl, sessionId, agentId);
  if (listed.status === 200) {
    await approveDiscovered(gatewayUrl);
  }
  return mcp(gatewayUrl, sessionId, agentId, {
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name, arguments: args },
  });
}

export async function resetMock(mockUrl: string): Promise<void> {
  await fetch(`${mockUrl}/admin/reset`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({}),
  });
}

export async function setMockFlag(
  mockUrl: string,
  path: "/admin/mcp/rug-pull" | "/admin/mcp/poison",
  enabled: boolean,
): Promise<void> {
  await fetch(`${mockUrl}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ enabled }),
  });
}
