import {
  boolean,
  doublePrecision,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
} from "drizzle-orm/pg-core";

export const auditEvents = pgTable("audit_events", {
  id: text("id").primaryKey(),
  seq: integer("seq").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull(),
  sessionId: text("session_id").notNull(),
  agentId: text("agent_id").notNull(),
  protocol: text("protocol").notNull(),
  route: text("route").notNull(),
  decision: text("decision").notNull(),
  reasons: jsonb("reasons").notNull(),
  riskScore: doublePrecision("risk_score").notNull(),
  owaspLlm: jsonb("owasp_llm").notNull(),
  mitreAtlas: jsonb("mitre_atlas").notNull(),
  latencyMs: doublePrecision("latency_ms").notNull(),
  metadata: jsonb("metadata").notNull(),
  prevHash: text("prev_hash").notNull(),
  eventHash: text("event_hash").notNull(),
});

export const sessions = pgTable("sessions", {
  id: text("id").primaryKey(),
  agentId: text("agent_id").notNull(),
  quarantined: boolean("quarantined").notNull().default(false),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull(),
});

export const hitlApprovals = pgTable("hitl_approvals", {
  id: text("id").primaryKey(),
  sessionId: text("session_id").notNull(),
  status: text("status").notNull(),
  payload: jsonb("payload").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull(),
});

export const mcpToolPins = pgTable("mcp_tool_pins", {
  serverId: text("server_id").notNull(),
  toolName: text("tool_name").notNull(),
  digest: text("digest").notNull(),
  status: text("status").notNull(),
  payload: jsonb("payload").notNull(),
});

export const policyVersions = pgTable("policy_versions", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  version: text("version").notNull(),
  digest: text("digest").notNull(),
  enforcement: text("enforcement").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull(),
});
