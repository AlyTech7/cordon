import { randomUUID } from "node:crypto";

import { drizzle } from "drizzle-orm/postgres-js";
import postgres from "postgres";

import { auditEvents } from "../db/schema.js";
import { eventHash, GENESIS_HASH } from "./hash.js";
import type {
  AuditEvent,
  AuditEventInput,
  AuditLedger,
  AuditVerifyResult,
} from "./types.js";

const CREATE_SQL = `
CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  seq INTEGER NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL,
  session_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  protocol TEXT NOT NULL,
  route TEXT NOT NULL,
  decision TEXT NOT NULL,
  reasons JSONB NOT NULL,
  risk_score DOUBLE PRECISION NOT NULL,
  owasp_llm JSONB NOT NULL,
  mitre_atlas JSONB NOT NULL,
  latency_ms DOUBLE PRECISION NOT NULL,
  metadata JSONB NOT NULL,
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  quarantined BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS hitl_approvals (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  status TEXT NOT NULL,
  payload JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS mcp_tool_pins (
  server_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  digest TEXT NOT NULL,
  status TEXT NOT NULL,
  payload JSONB NOT NULL,
  PRIMARY KEY (server_id, tool_name)
);
CREATE TABLE IF NOT EXISTS policy_versions (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  digest TEXT NOT NULL,
  enforcement TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);
`;

function payloadOf(event: Omit<AuditEvent, "prevHash" | "eventHash">): unknown {
  return {
    id: event.id,
    seq: event.seq,
    createdAt: event.createdAt,
    sessionId: event.sessionId,
    agentId: event.agentId,
    protocol: event.protocol,
    route: event.route,
    decision: event.decision,
    reasons: event.reasons,
    riskScore: event.riskScore,
    owaspLlm: event.owaspLlm,
    mitreAtlas: event.mitreAtlas,
    latencyMs: event.latencyMs,
    metadata: event.metadata ?? {},
  };
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter((item): item is string => typeof item === "string");
}

export class PostgresAuditLedger implements AuditLedger {
  private readonly sql: ReturnType<typeof postgres>;
  private readonly db: ReturnType<typeof drizzle>;

  constructor(databaseUrl: string) {
    this.sql = postgres(databaseUrl, { max: 8 });
    this.db = drizzle(this.sql);
  }

  async migrate(): Promise<void> {
    await this.sql.unsafe(CREATE_SQL);
  }

  async append(input: AuditEventInput): Promise<AuditEvent> {
    return this.sql.begin(async (tx) => {
      await tx`SELECT pg_advisory_xact_lock(742001)`;
      const last = await tx<{ seq: number; event_hash: string }[]>`
        SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1 FOR UPDATE
      `;
      const prev = last[0];
      const prevHash = prev?.event_hash ?? GENESIS_HASH;
      const seq = (prev?.seq ?? 0) + 1;
      const unsigned = {
        id: randomUUID(),
        seq,
        createdAt: new Date().toISOString(),
        sessionId: input.sessionId,
        agentId: input.agentId,
        protocol: input.protocol,
        route: input.route,
        decision: input.decision,
        reasons: [...input.reasons],
        riskScore: input.riskScore,
        owaspLlm: [...input.owaspLlm],
        mitreAtlas: [...input.mitreAtlas],
        latencyMs: input.latencyMs,
        metadata: input.metadata ?? {},
      };
      const hash = eventHash(prevHash, payloadOf(unsigned));
      await tx`
        INSERT INTO audit_events (
          id, seq, created_at, session_id, agent_id, protocol, route, decision,
          reasons, risk_score, owasp_llm, mitre_atlas, latency_ms, metadata, prev_hash, event_hash
        ) VALUES (
          ${unsigned.id}, ${unsigned.seq}, ${unsigned.createdAt}, ${unsigned.sessionId},
          ${unsigned.agentId}, ${unsigned.protocol}, ${unsigned.route}, ${unsigned.decision},
          ${tx.json(JSON.parse(JSON.stringify(unsigned.reasons)))}, ${unsigned.riskScore}, ${tx.json(JSON.parse(JSON.stringify(unsigned.owaspLlm)))},
          ${tx.json(JSON.parse(JSON.stringify(unsigned.mitreAtlas)))}, ${unsigned.latencyMs}, ${tx.json(JSON.parse(JSON.stringify(unsigned.metadata)))},
          ${prevHash}, ${hash}
        )
      `;
      return { ...unsigned, prevHash, eventHash: hash };
    });
  }

  async list(limit = 200): Promise<readonly AuditEvent[]> {
    const rows = await this.db.select().from(auditEvents);
    return rows
      .sort((a, b) => a.seq - b.seq)
      .slice(-limit)
      .map((row) => ({
        id: row.id,
        seq: row.seq,
        createdAt: row.createdAt.toISOString(),
        sessionId: row.sessionId,
        agentId: row.agentId,
        protocol: row.protocol as AuditEvent["protocol"],
        route: row.route,
        decision: row.decision,
        reasons: asStringArray(row.reasons),
        riskScore: row.riskScore,
        owaspLlm: asStringArray(row.owaspLlm),
        mitreAtlas: asStringArray(row.mitreAtlas),
        latencyMs: row.latencyMs,
        metadata: (row.metadata ?? {}) as Record<string, unknown>,
        prevHash: row.prevHash,
        eventHash: row.eventHash,
      }));
  }

  async verify(): Promise<AuditVerifyResult> {
    const events = await this.list(100_000);
    let prevHash = GENESIS_HASH;
    for (const event of events) {
      if (event.prevHash !== prevHash) {
        return {
          ok: false,
          length: events.length,
          brokenAtSeq: event.seq,
          reason: "prev_hash mismatch",
        };
      }
      const expected = eventHash(event.prevHash, payloadOf(event));
      if (expected !== event.eventHash) {
        return {
          ok: false,
          length: events.length,
          brokenAtSeq: event.seq,
          reason: "event_hash mismatch",
        };
      }
      prevHash = event.eventHash;
    }
    return { ok: true, length: events.length };
  }

  async close(): Promise<void> {
    await this.sql.end({ timeout: 5 });
  }
}
