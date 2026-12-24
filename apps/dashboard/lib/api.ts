export interface AuditEvent {
  id: string;
  seq: number;
  createdAt: string;
  sessionId: string;
  agentId: string;
  protocol: string;
  route: string;
  decision: string;
  reasons: string[];
  riskScore: number;
  owaspLlm: string[];
  mitreAtlas: string[];
  latencyMs: number;
  prevHash: string;
  eventHash: string;
  metadata?: {
    originalText?: string | null;
    sanitizedText?: string | null;
    toolName?: string | null;
    arguments?: unknown;
    taint?: {
      labels: string[];
      quarantined: boolean;
      transitions: Array<{ atMs: number; source: string; added: string[]; labels: string[] }>;
    };
    timings?: Array<{ rule: string; durationMs: number }>;
    injectionScore?: number;
    dlpKinds?: string[];
  };
}

export interface Overview {
  requests: number;
  requestsPerMin: number;
  blocked: number;
  tokenized: number;
  wouldBlock: number;
  pendingHitl: number;
  quarantined: number;
  blockRate: number;
  tokenizeRate: number;
  p50: number;
  p95: number;
  owasp: Record<string, number>;
  atlas: Record<string, number>;
}

export interface HitlTicket {
  id: string;
  sessionId: string;
  agentId: string;
  toolName: string;
  arguments: unknown;
  reasons: string[];
  riskScore: number;
  createdAt: string;
  status: string;
}

export interface McpPin {
  serverId: string;
  toolName: string;
  digest: string;
  description: string;
  status: string;
  pinnedAtMs: number;
}

async function readJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, { cache: "no-store", ...init });
  if (!response.ok) {
    throw new Error(`${url} failed: ${response.status}`);
  }
  return (await response.json()) as T;
}

export const api = {
  overview: () => readJson<Overview>("/cp/api/overview"),
  events: (limit = 200) => readJson<{ events: AuditEvent[] }>(`/cp/api/audit/events?limit=${limit}`),
  sessions: () =>
    readJson<{
      sessions: Array<{
        sessionId: string;
        events: number;
        lastDecision: string;
        lastAt: string | null;
        maxRisk: number;
      }>;
    }>("/cp/api/sessions"),
  session: (id: string) => readJson<{ sessionId: string; events: AuditEvent[] }>(`/cp/api/sessions/${id}`),
  sessionTaint: (id: string) =>
    readJson<{
      sessionId: string;
      taint: { labels: string[]; quarantined: boolean; transitions: Array<{ source: string; added: string[] }> };
    }>(`/gw/api/sessions/${id}`),
  verify: () => readJson<{ ok: boolean; length: number; brokenAtSeq?: number; reason?: string }>("/cp/api/audit/verify"),
  hitl: () => readJson<{ tickets: HitlTicket[] }>("/cp/api/hitl/pending"),
  approve: (id: string) =>
    readJson<HitlTicket>(`/cp/api/hitl/${id}/approve`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    }),
  deny: (id: string) =>
    readJson<HitlTicket>(`/cp/api/hitl/${id}/deny`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    }),
  pins: () => readJson<{ pins: McpPin[] }>("/gw/api/mcp/pins"),
  approvePin: (toolName: string) =>
    readJson<McpPin>("/gw/api/mcp/pins/approve", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ toolName }),
    }),
  revokePin: (toolName: string) =>
    readJson<{ ok: boolean }>("/gw/api/mcp/pins/revoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ toolName }),
    }),
  policy: () =>
    readJson<{
      name: string;
      version: string;
      digest: string;
      enforcement: string;
      failMode: string;
      yaml: string;
    }>("/gw/api/policy"),
  setEnforcement: (enforcement: "shadow" | "enforce") =>
    readJson<{ enforcement: string }>("/gw/api/policy/enforcement", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ enforcement }),
    }),
  simulate: (payload: Record<string, unknown>) =>
    readJson<Record<string, unknown>>("/gw/api/simulate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    }),
  runtime: () =>
    readJson<{ quarantined: number; sessions: Array<{ sessionId: string; quarantined: boolean }> }>(
      "/gw/api/runtime",
    ),
};
