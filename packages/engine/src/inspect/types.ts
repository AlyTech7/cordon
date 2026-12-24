import type { DlpFinding } from "../dlp/types.js";
import type { InjectionScore, InspectionChannel } from "../injection/types.js";
import type { McpToolDefinition, McpToolInspection } from "../mcp/types.js";
import type { RiskScore } from "../risk/scorer.js";
import type { SessionTaintState } from "../taint/types.js";
import type { ToolGuardResult } from "../tools/guard.js";

export type EngineDecision =
  | "ALLOW"
  | "REDACT"
  | "TOKENIZE"
  | "BLOCK"
  | "ALERT"
  | "REQUIRE_APPROVAL"
  | "WOULD_BLOCK";

export interface RuleTiming {
  readonly rule: string;
  readonly durationMs: number;
}

export interface InspectResult {
  readonly decision: EngineDecision;
  readonly enforcedDecision: EngineDecision;
  readonly reasons: readonly string[];
  readonly sanitizedText?: string | undefined;
  readonly dlp: readonly DlpFinding[];
  readonly injection: InjectionScore;
  readonly toolGuard?: ToolGuardResult | undefined;
  readonly mcp?: readonly McpToolInspection[] | undefined;
  readonly taint: SessionTaintState;
  readonly risk: RiskScore;
  readonly timings: readonly RuleTiming[];
  readonly owaspLlm: readonly string[];
  readonly mitreAtlas: readonly string[];
}

export interface LlmInspectInput {
  readonly sessionId: string;
  readonly agentId: string;
  readonly channel: Extract<InspectionChannel, "llm_ingress" | "llm_egress">;
  readonly text: string;
  readonly systemPrompt?: string | undefined;
}

export interface McpListInspectInput {
  readonly sessionId: string;
  readonly serverId: string;
  readonly tools: readonly McpToolDefinition[];
}

export interface McpCallInspectInput {
  readonly sessionId: string;
  readonly agentId: string;
  readonly serverId: string;
  readonly toolName: string;
  readonly arguments: unknown;
}

export interface McpResultInspectInput {
  readonly sessionId: string;
  readonly serverId: string;
  readonly toolName: string;
  readonly content: string;
}
