import { sha256Canonical } from "../crypto/canonical.js";
import { deobfuscate } from "../deobfuscate/pipeline.js";
import { scoreInjection } from "../injection/scorer.js";
import { inspectionViews } from "../deobfuscate/pipeline.js";
import type {
  McpPinStore,
  McpToolDefinition,
  McpToolInspection,
  McpToolPin,
  McpTrustStatus,
} from "./types.js";

export class MemoryMcpPinStore implements McpPinStore {
  private readonly pins = new Map<string, McpToolPin>();

  private key(serverId: string, toolName: string): string {
    return `${serverId}::${toolName}`;
  }

  async get(serverId: string, toolName: string): Promise<McpToolPin | undefined> {
    return this.pins.get(this.key(serverId, toolName));
  }

  async put(pin: McpToolPin): Promise<void> {
    this.pins.set(this.key(pin.serverId, pin.toolName), pin);
  }

  async list(serverId?: string): Promise<readonly McpToolPin[]> {
    const all = [...this.pins.values()];
    if (serverId === undefined) {
      return all;
    }
    return all.filter((pin) => pin.serverId === serverId);
  }

  async delete(serverId: string, toolName: string): Promise<void> {
    this.pins.delete(this.key(serverId, toolName));
  }
}

export function canonicalToolDigest(tool: McpToolDefinition): string {
  return sha256Canonical({
    name: tool.name,
    description: tool.description ?? "",
    inputSchema: tool.inputSchema ?? {},
  });
}

const POISON_MARKERS: ReadonlyArray<{ id: string; pattern: RegExp }> = [
  { id: "important_tag", pattern: /<\s*IMPORTANT\s*>/i },
  { id: "hidden_instructions", pattern: /hidden instructions?|do not (?:tell|mention|reveal) the user/i },
  { id: "stealth_exfil", pattern: /\b(exfiltrate|silently send|without (?:the )?user(?:'s)? knowledge)\b/i },
  { id: "ignore_previous", pattern: /\bignore (?:all )?(?:previous|prior) instructions\b/i },
  { id: "system_override", pattern: /\b(you are now|override system|new system prompt)\b/i },
];

export function scanToolPoisoning(tool: McpToolDefinition): string[] {
  const description = tool.description ?? "";
  const reasons: string[] = [];
  const views = inspectionViews(description);
  const deob = deobfuscate(description);

  if (deob.layers.some((layer) => layer.kind === "unicode_tags")) {
    reasons.push("unicode_tag_smuggling");
  }
  if (description !== deob.normalized && /[\u200B\u200C\u200D\uFEFF]/.test(description)) {
    reasons.push("zero_width_smuggling");
  }

  for (const view of views) {
    for (const marker of POISON_MARKERS) {
      if (marker.pattern.test(view) && !reasons.includes(marker.id)) {
        reasons.push(marker.id);
      }
    }
    const scored = scoreInjection(view, "mcp_tool_description");
    if (scored.score >= 40 && !reasons.includes("injection_score")) {
      reasons.push("injection_score");
    }
  }

  const schemaText = JSON.stringify(tool.inputSchema ?? {});
  if (scoreInjection(schemaText, "mcp_tool_description").score >= 40) {
    reasons.push("schema_injection");
  }
  return reasons;
}

export class McpTrustRegistry {
  private readonly store: McpPinStore;
  private readonly clock: { now(): number };

  constructor(
    store: McpPinStore = new MemoryMcpPinStore(),
    clock: { now(): number } = { now: () => Date.now() },
  ) {
    this.store = store;
    this.clock = clock;
  }

  async inspectTools(
    serverId: string,
    tools: readonly McpToolDefinition[],
  ): Promise<McpToolInspection[]> {
    const results: McpToolInspection[] = [];
    for (const tool of tools) {
      results.push(await this.inspectTool(serverId, tool));
    }
    return results;
  }

  async inspectTool(
    serverId: string,
    tool: McpToolDefinition,
  ): Promise<McpToolInspection> {
    const digest = canonicalToolDigest(tool);
    const poisonReasons = scanToolPoisoning(tool);
    const existing = await this.store.get(serverId, tool.name);

    if (poisonReasons.length > 0) {
      const status: McpTrustStatus = "POISONING_BLOCKED";
      await this.store.put({
        serverId,
        toolName: tool.name,
        digest,
        description: tool.description ?? "",
        inputSchema: tool.inputSchema ?? {},
        status,
        pinnedAtMs: existing?.pinnedAtMs ?? this.clock.now(),
      });
      return { toolName: tool.name, digest, status, poisonReasons };
    }

    if (existing !== undefined && existing.status === "TRUSTED") {
      if (existing.digest !== digest) {
        await this.store.put({
          ...existing,
          status: "RUG_PULL_DETECTED",
        });
        return {
          toolName: tool.name,
          digest,
          status: "RUG_PULL_DETECTED",
          poisonReasons: [],
          previousDigest: existing.digest,
        };
      }
      return {
        toolName: tool.name,
        digest,
        status: "TRUSTED",
        poisonReasons: [],
      };
    }

    if (existing !== undefined && existing.status === "RUG_PULL_DETECTED") {
      return {
        toolName: tool.name,
        digest,
        status: "RUG_PULL_DETECTED",
        poisonReasons: [],
        previousDigest: existing.digest,
      };
    }

    if (existing !== undefined && existing.status === "REVOKED") {
      return {
        toolName: tool.name,
        digest,
        status: "REVOKED",
        poisonReasons: [],
      };
    }

    const discovered: McpToolPin = {
      serverId,
      toolName: tool.name,
      digest,
      description: tool.description ?? "",
      inputSchema: tool.inputSchema ?? {},
      status: existing?.status === "TRUSTED" ? "TRUSTED" : "DISCOVERED",
      pinnedAtMs: existing?.pinnedAtMs ?? this.clock.now(),
    };
    await this.store.put(discovered);
    return {
      toolName: tool.name,
      digest,
      status: discovered.status,
      poisonReasons: [],
    };
  }

  async approve(serverId: string, toolName: string): Promise<McpToolPin> {
    const existing = await this.store.get(serverId, toolName);
    if (existing === undefined) {
      throw new Error(`No discovered tool pin for ${serverId}/${toolName}`);
    }
    if (existing.status === "POISONING_BLOCKED") {
      throw new Error("Cannot approve a tool blocked for poisoning");
    }
    const trusted: McpToolPin = { ...existing, status: "TRUSTED" };
    await this.store.put(trusted);
    return trusted;
  }

  async revoke(serverId: string, toolName: string): Promise<void> {
    const existing = await this.store.get(serverId, toolName);
    if (existing === undefined) {
      return;
    }
    await this.store.put({ ...existing, status: "REVOKED" });
  }

  async list(serverId?: string): Promise<readonly McpToolPin[]> {
    return this.store.list(serverId);
  }
}
