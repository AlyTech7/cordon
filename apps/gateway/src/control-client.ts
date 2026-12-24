import type { InspectResult } from "@cordon/engine";

export interface ControlClient {
  audit(event: {
    sessionId: string;
    agentId: string;
    protocol: "llm" | "mcp" | "system";
    route: string;
    decision: string;
    reasons: readonly string[];
    riskScore: number;
    owaspLlm: readonly string[];
    mitreAtlas: readonly string[];
    latencyMs: number;
    metadata?: Record<string, unknown>;
  }): Promise<void>;
  createHitl(input: {
    sessionId: string;
    agentId: string;
    toolName: string;
    arguments: unknown;
    reasons: readonly string[];
    riskScore: number;
  }): Promise<{ id: string }>;
  waitHitl(id: string): Promise<{ status: string }>;
}

export class HttpControlClient implements ControlClient {
  constructor(
    private readonly baseUrl: string,
    private readonly token: string,
  ) {}

  private headers(): Record<string, string> {
    return {
      "content-type": "application/json",
      "x-cordon-internal-token": this.token,
    };
  }

  async audit(event: Parameters<ControlClient["audit"]>[0]): Promise<void> {
    const response = await fetch(`${this.baseUrl}/internal/audit`, {
      method: "POST",
      headers: this.headers(),
      body: JSON.stringify(event),
    });
    if (!response.ok) {
      throw new Error(`audit write failed: ${response.status}`);
    }
  }

  async createHitl(
    input: Parameters<ControlClient["createHitl"]>[0],
  ): Promise<{ id: string }> {
    const response = await fetch(`${this.baseUrl}/api/hitl`, {
      method: "POST",
      headers: this.headers(),
      body: JSON.stringify(input),
    });
    if (!response.ok) {
      throw new Error(`HITL create failed: ${response.status}`);
    }
    return (await response.json()) as { id: string };
  }

  async waitHitl(id: string): Promise<{ status: string }> {
    const response = await fetch(`${this.baseUrl}/api/hitl/${id}/wait`, {
      headers: this.headers(),
    });
    if (!response.ok) {
      throw new Error(`HITL wait failed: ${response.status}`);
    }
    return (await response.json()) as { status: string };
  }
}

export function auditFromInspect(
  sessionId: string,
  agentId: string,
  protocol: "llm" | "mcp",
  route: string,
  result: InspectResult,
  latencyMs: number,
  extras?: {
    originalText?: string;
    sanitizedText?: string;
    toolName?: string;
    arguments?: unknown;
  },
): Parameters<ControlClient["audit"]>[0] {
  return {
    sessionId,
    agentId,
    protocol,
    route,
    decision: result.decision,
    reasons: result.reasons,
    riskScore: result.risk.score,
    owaspLlm: result.owaspLlm,
    mitreAtlas: result.mitreAtlas,
    latencyMs,
    metadata: {
      originalText: extras?.originalText ?? null,
      sanitizedText: extras?.sanitizedText ?? result.sanitizedText ?? null,
      toolName: extras?.toolName ?? null,
      arguments: extras?.arguments ?? null,
      taint: result.taint,
      timings: result.timings,
      injectionScore: result.injection.score,
      dlpKinds: result.dlp.map((item) => item.kind),
    },
  };
}
