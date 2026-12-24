import type { JsonValue } from "../json.js";

export interface McpToolDefinition {
  readonly name: string;
  readonly description?: string;
  readonly inputSchema?: JsonValue;
}

export type McpTrustStatus =
  | "DISCOVERED"
  | "TRUSTED"
  | "POISONING_BLOCKED"
  | "RUG_PULL_DETECTED"
  | "REVOKED";

export interface McpToolPin {
  readonly serverId: string;
  readonly toolName: string;
  readonly digest: string;
  readonly description: string;
  readonly inputSchema: JsonValue;
  readonly status: McpTrustStatus;
  readonly pinnedAtMs: number;
}

export interface McpPinStore {
  get(serverId: string, toolName: string): Promise<McpToolPin | undefined>;
  put(pin: McpToolPin): Promise<void>;
  list(serverId?: string): Promise<readonly McpToolPin[]>;
  delete(serverId: string, toolName: string): Promise<void>;
}

export interface McpToolInspection {
  readonly toolName: string;
  readonly digest: string;
  readonly status: McpTrustStatus;
  readonly poisonReasons: readonly string[];
  readonly previousDigest?: string;
}
