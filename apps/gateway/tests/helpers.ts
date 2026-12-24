export const TEST_CLIENT_KEY = "cordon-local-client";
export const TEST_OPERATOR_TOKEN = "cordon-local-operator";
export const TEST_INTERNAL_TOKEN = "test-token";

export function clientHeaders(sessionToken?: string): Record<string, string> {
  return {
    "content-type": "application/json",
    authorization: `Bearer ${TEST_CLIENT_KEY}`,
    ...(sessionToken !== undefined ? { "x-cordon-session-id": sessionToken } : {}),
  };
}

export function operatorHeaders(): Record<string, string> {
  return {
    "content-type": "application/json",
    "x-cordon-operator-token": TEST_OPERATOR_TOKEN,
  };
}

export function sessionFrom(response: Response): string {
  const token = response.headers.get("x-cordon-session-id");
  if (token === null || token.length === 0) {
    throw new Error("missing session token");
  }
  return token;
}

export async function approveDiscoveredTools(gatewayUrl: string): Promise<void> {
  const listed = await fetch(`${gatewayUrl}/api/mcp/pins`, { headers: operatorHeaders() });
  const body = (await listed.json()) as { pins: Array<{ toolName: string; status: string }> };
  for (const pin of body.pins) {
    if (pin.status === "DISCOVERED") {
      await fetch(`${gatewayUrl}/api/mcp/pins/approve`, {
        method: "POST",
        headers: operatorHeaders(),
        body: JSON.stringify({ toolName: pin.toolName }),
      });
    }
  }
}

export async function listAndApprove(gatewayUrl: string, sessionToken?: string): Promise<string> {
  const listed = await fetch(`${gatewayUrl}/mcp`, {
    method: "POST",
    headers: clientHeaders(sessionToken),
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });
  if (!listed.ok) {
    throw new Error(`tools/list failed: ${listed.status} ${await listed.text()}`);
  }
  await approveDiscoveredTools(gatewayUrl);
  return sessionFrom(listed);
}
