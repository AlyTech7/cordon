export interface AuditEventInput {
  readonly sessionId: string;
  readonly agentId: string;
  readonly protocol: "llm" | "mcp" | "system";
  readonly route: string;
  readonly decision: string;
  readonly reasons: readonly string[];
  readonly riskScore: number;
  readonly owaspLlm: readonly string[];
  readonly mitreAtlas: readonly string[];
  readonly latencyMs: number;
  readonly metadata?: Record<string, unknown>;
}

export interface AuditEvent extends AuditEventInput {
  readonly id: string;
  readonly seq: number;
  readonly createdAt: string;
  readonly prevHash: string;
  readonly eventHash: string;
}

export interface AuditVerifyResult {
  readonly ok: boolean;
  readonly length: number;
  readonly brokenAtSeq?: number;
  readonly reason?: string;
}

export interface AuditLedger {
  append(input: AuditEventInput): Promise<AuditEvent>;
  list(limit?: number): Promise<readonly AuditEvent[]>;
  verify(): Promise<AuditVerifyResult>;
}
