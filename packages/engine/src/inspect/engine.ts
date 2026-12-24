import {
  TokenVault,
  type TokenCategory,
} from "@cordon/vault";

import { CanaryEngine, injectCanaryIntoSystemPrompt } from "../canary/engine.js";
import { categoryForFinding } from "../dlp/detectors.js";
import { applySpans, redactFindings, scanDlp } from "../dlp/scanner.js";
import type { DlpFinding } from "../dlp/types.js";
import {
  scoreInjectionWithClassifier,
} from "../injection/scorer.js";
import type { SemanticClassifier } from "../injection/types.js";
import { McpTrustRegistry } from "../mcp/inspect.js";
import type { CompiledPolicy } from "../policy/compiler.js";
import { scoreRisk } from "../risk/scorer.js";
import { TaintTracker } from "../taint/tracker.js";
import type { TaintLabel } from "../taint/types.js";
import { guardToolCall } from "../tools/guard.js";
import { SlidingWindowRateLimiter, TokenBudgetTracker } from "../budget/limiter.js";
import type {
  EngineDecision,
  InspectResult,
  LlmInspectInput,
  McpCallInspectInput,
  McpListInspectInput,
  McpResultInspectInput,
  RuleTiming,
} from "./types.js";

export interface CordonEngineOptions {
  readonly policy: CompiledPolicy;
  readonly vault: TokenVault;
  readonly canarySecret: Buffer;
  readonly classifier?: SemanticClassifier;
  readonly taint?: TaintTracker;
  readonly mcp?: McpTrustRegistry;
  readonly rateLimiter?: SlidingWindowRateLimiter;
  readonly budgets?: TokenBudgetTracker;
}

const EXFIL_TOOLS_DEFAULT = [
  "http_request",
  "send_email",
  "execute_shell",
  "git_push",
];

export class CordonEngine {
  policy: CompiledPolicy;
  readonly vault: TokenVault;
  readonly taint: TaintTracker;
  readonly mcp: McpTrustRegistry;
  readonly canary: CanaryEngine;
  private readonly classifier: SemanticClassifier | undefined;
  private readonly rateLimiter: SlidingWindowRateLimiter;
  private readonly budgets: TokenBudgetTracker;

  constructor(options: CordonEngineOptions) {
    this.policy = options.policy;
    this.vault = options.vault;
    this.taint = options.taint ?? new TaintTracker();
    this.mcp = options.mcp ?? new McpTrustRegistry();
    this.canary = new CanaryEngine(options.canarySecret);
    this.classifier = options.classifier;
    this.rateLimiter = options.rateLimiter ?? new SlidingWindowRateLimiter();
    this.budgets = options.budgets ?? new TokenBudgetTracker();
  }

  replacePolicy(policy: CompiledPolicy): void {
    this.policy = policy;
  }

  prepareSystemPrompt(sessionId: string, systemPrompt: string): string {
    if (!this.policy.bundle.spec.canary.enabled) {
      return systemPrompt;
    }
    const record = this.canary.get(sessionId) ?? this.canary.issue(sessionId);
    if (!this.policy.bundle.spec.canary.injectIntoSystemPrompt) {
      return systemPrompt;
    }
    return injectCanaryIntoSystemPrompt(systemPrompt, record.token);
  }

  consumeBudget(agentId: string, tokens: number, usd: number): ReturnType<TokenBudgetTracker["consume"]> {
    return this.budgets.consume({
      agentId,
      tokens,
      usd,
      maxTokensPerDay: this.policy.bundle.spec.budgets.maxTokensPerDay,
      maxUsdPerDay: this.policy.bundle.spec.budgets.maxUsdPerDay,
    });
  }

  wouldExceedBudget(agentId: string, tokens: number, usd: number): ReturnType<TokenBudgetTracker["wouldExceed"]> {
    return this.budgets.wouldExceed({
      agentId,
      tokens,
      usd,
      maxTokensPerDay: this.policy.bundle.spec.budgets.maxTokensPerDay,
      maxUsdPerDay: this.policy.bundle.spec.budgets.maxUsdPerDay,
    });
  }

  async inspectLlm(input: LlmInspectInput): Promise<InspectResult> {
    const timings: RuleTiming[] = [];
    const reasons: string[] = [];
    let decision: EngineDecision = "ALLOW";

    const rate = this.timed(timings, "rate_limit", () =>
      this.rateLimiter.allow(
        input.agentId,
        this.policy.bundle.spec.budgets.maxRequestsPerMinute,
        60_000,
      ),
    );
    if (!rate.allowed) {
      reasons.push("RATE_LIMIT_EXCEEDED");
      decision = "BLOCK";
    }

    const quarantined = await this.taint.get(input.sessionId);
    if (quarantined.quarantined) {
      reasons.push("SESSION_QUARANTINED");
      decision = "BLOCK";
    }

    if (input.channel === "llm_ingress") {
      await this.taint.addLabels(input.sessionId, "user_prompt", ["TRUSTED_USER"]);
    }
    if (input.systemPrompt !== undefined) {
      await this.taint.addLabels(input.sessionId, "system_prompt", ["TRUSTED_SYSTEM"]);
      this.prepareSystemPrompt(input.sessionId, input.systemPrompt);
    }

    const injection = await this.timedAsync(timings, "injection", () =>
      scoreInjectionWithClassifier(
        input.text,
        input.channel,
        this.policy.bundle.spec.injection.enableSemanticClassifier
          ? this.classifier
          : undefined,
        {
          min: this.policy.bundle.spec.injection.grayZoneMin,
          max: this.policy.bundle.spec.injection.grayZoneMax,
        },
      ),
    );

    if (injection.score >= this.policy.bundle.spec.injection.blockThreshold) {
      reasons.push("PROMPT_INJECTION");
      decision = "BLOCK";
    } else if (injection.score >= this.policy.bundle.spec.injection.alertThreshold) {
      reasons.push("PROMPT_INJECTION_ALERT");
      if (decision === "ALLOW") {
        decision = "ALERT";
      }
    }

    const dlp = this.timed(timings, "dlp", () => scanDlp(input.text).findings);
    const labels: TaintLabel[] = [];
    if (dlp.some((item) => item.sensitivity === "SECRET")) {
      labels.push("SENSITIVE_SECRET");
    }
    if (dlp.some((item) => item.sensitivity === "PII" || item.sensitivity === "PCI")) {
      labels.push("SENSITIVE_PII");
    }
    if (labels.length > 0) {
      await this.taint.addLabels(input.sessionId, "dlp", labels);
    }

    let sanitizedText = input.text;
    if (dlp.length > 0) {
      const dlpDecision = await this.applyDlp(input.sessionId, input.text, dlp);
      sanitizedText = dlpDecision.text;
      reasons.push(...dlpDecision.reasons);
      decision = stronger(decision, dlpDecision.decision);
    }

    if (this.policy.bundle.spec.canary.enabled) {
      if (this.canary.get(input.sessionId) === undefined) {
        this.canary.issue(input.sessionId);
      }
      const leak = this.timed(timings, "canary", () =>
        this.canary.inspect(input.sessionId, `${input.text}\n${sanitizedText}`),
      );
      if (leak !== undefined && input.channel === "llm_egress") {
        reasons.push("CANARY_EXFILTRATION");
        decision = "BLOCK";
        await this.taint.quarantine(input.sessionId, "canary_exfiltration");
      }
    }

    return this.finalize({
      sessionId: input.sessionId,
      decision,
      reasons,
      sanitizedText,
      dlp,
      injection,
      timings,
    });
  }

  async inspectMcpToolsList(input: McpListInspectInput): Promise<InspectResult> {
    const timings: RuleTiming[] = [];
    const inspections = await this.timedAsync(timings, "mcp_pin", () =>
      this.mcp.inspectTools(input.serverId, input.tools),
    );
    const reasons: string[] = [];
    let decision: EngineDecision = "ALLOW";
    for (const item of inspections) {
      if (
        item.status === "POISONING_BLOCKED" &&
        this.policy.bundle.spec.mcp.blockOnPoison
      ) {
        reasons.push("MCP_TOOL_POISONING");
        decision = "BLOCK";
      }
      if (
        item.status === "RUG_PULL_DETECTED" &&
        this.policy.bundle.spec.mcp.blockOnRugPull
      ) {
        reasons.push("MCP_RUG_PULL_DETECTED");
        decision = "BLOCK";
      }
    }
    const injectionText = input.tools
      .map((tool) => `${tool.name}\n${tool.description ?? ""}`)
      .join("\n");
    const injection = await scoreInjectionWithClassifier(
      injectionText,
      "mcp_tool_description",
      undefined,
      { min: 40, max: 70 },
    );
    const taint = await this.taint.get(input.sessionId);
    const result = this.finalizeSync({
      decision,
      reasons,
      dlp: [],
      injection,
      mcp: inspections,
      taint,
      timings,
      toolBlocked: decision === "BLOCK",
      mcpCritical: decision === "BLOCK",
    });
    return result;
  }

  async inspectMcpToolCall(input: McpCallInspectInput): Promise<InspectResult> {
    const timings: RuleTiming[] = [];
    const reasons: string[] = [];
    let decision: EngineDecision = "ALLOW";

    const pin = await this.mcp.list(input.serverId);
    const toolPin = pin.find((item) => item.toolName === input.toolName);
    if (this.policy.bundle.spec.mcp.requirePinBeforeCall) {
      if (toolPin === undefined || toolPin.status !== "TRUSTED") {
        reasons.push("MCP_TOOL_NOT_TRUSTED");
        decision = "BLOCK";
      }
    }
    if (toolPin?.status === "RUG_PULL_DETECTED" || toolPin?.status === "POISONING_BLOCKED" || toolPin?.status === "REVOKED") {
      reasons.push(`MCP_TOOL_${toolPin.status}`);
      decision = "BLOCK";
    }

    const allowed = this.policy.bundle.spec.tools.allowedTools;
    if (
      this.policy.bundle.spec.tools.denyByDefaultUnknownTools &&
      allowed.length > 0 &&
      !allowed.includes(input.toolName)
    ) {
      reasons.push("TOOL_NOT_ALLOWLISTED");
      decision = "BLOCK";
    }

    const toolGuard = await this.timedAsync(timings, "tool_guard", () =>
      guardToolCall({ name: input.toolName, arguments: input.arguments }),
    );
    if (toolGuard.blocked) {
      if (toolGuard.ssrf.length > 0 && this.policy.bundle.spec.tools.ssrf) {
        reasons.push("TOOL_SSRF");
        decision = "BLOCK";
      }
      if (toolGuard.shell.length > 0 && this.policy.bundle.spec.tools.shell) {
        reasons.push("TOOL_SHELL_INJECTION");
        decision = "BLOCK";
      }
      if (toolGuard.sqli.length > 0 && this.policy.bundle.spec.tools.sqli) {
        reasons.push("TOOL_SQLI");
        decision = "BLOCK";
      }
      if (toolGuard.path.length > 0 && this.policy.bundle.spec.tools.pathTraversal) {
        reasons.push("TOOL_PATH_TRAVERSAL");
        decision = "BLOCK";
      }
    }

    const argText = JSON.stringify(input.arguments ?? {});
    const dlp = scanDlp(argText).findings;
    if (dlp.some((item) => item.sensitivity === "SECRET")) {
      await this.taint.addLabels(input.sessionId, "tool_args", ["SENSITIVE_SECRET"]);
    }
    if (dlp.some((item) => item.sensitivity === "PII" || item.sensitivity === "PCI")) {
      await this.taint.addLabels(input.sessionId, "tool_args", ["SENSITIVE_PII"]);
    }

    const leak = this.canary.inspect(input.sessionId, argText);
    if (leak !== undefined) {
      reasons.push("CANARY_EXFILTRATION");
      decision = "BLOCK";
      await this.taint.quarantine(input.sessionId, "canary_exfiltration");
    }

    const taintState = await this.taint.get(input.sessionId);
    const outbound = this.policy.bundle.spec.taint.outboundTools;
    const isOutbound =
      outbound.includes(input.toolName) ||
      EXFIL_TOOLS_DEFAULT.includes(input.toolName);
    if (this.taint.hasUntrustedPlusSensitive(taintState) && isOutbound) {
      reasons.push("TAINT_EXFILTRATION");
      decision =
        this.policy.bundle.spec.taint.action === "REQUIRE_APPROVAL"
          ? stronger(decision, "REQUIRE_APPROVAL")
          : "BLOCK";
    }

    const injection = await scoreInjectionWithClassifier(
      argText,
      "tool_arguments",
      undefined,
      { min: 40, max: 70 },
    );
    if (injection.score >= this.policy.bundle.spec.injection.blockThreshold) {
      reasons.push("PROMPT_INJECTION");
      decision = "BLOCK";
    }

    return this.finalize({
      sessionId: input.sessionId,
      decision,
      reasons,
      dlp,
      injection,
      toolGuard,
      timings,
      toolBlocked: toolGuard.blocked || decision === "BLOCK",
    });
  }

  async inspectMcpToolResult(input: McpResultInspectInput): Promise<InspectResult> {
    await this.taint.addLabels(input.sessionId, `mcp:${input.toolName}`, [
      "UNTRUSTED_EXTERNAL",
    ]);
    return this.inspectLlm({
      sessionId: input.sessionId,
      agentId: input.serverId,
      channel: "llm_egress",
      text: input.content,
    }).then(async (egress) => {
      const injection = await scoreInjectionWithClassifier(
        input.content,
        "mcp_tool_result",
        undefined,
        { min: 40, max: 70 },
      );
      let decision = egress.decision;
      const reasons = [...egress.reasons];
      if (injection.score >= this.policy.bundle.spec.injection.blockThreshold) {
        reasons.push("INDIRECT_PROMPT_INJECTION");
        decision = "BLOCK";
      }
      const taint = await this.taint.get(input.sessionId);
      return this.finalizeSync({
        decision,
        reasons,
        sanitizedText: egress.sanitizedText,
        dlp: egress.dlp,
        injection,
        taint,
        timings: egress.timings,
        toolBlocked: false,
        mcpCritical: false,
      });
    });
  }

  private async applyDlp(
    sessionId: string,
    text: string,
    findings: readonly DlpFinding[],
  ): Promise<{ text: string; decision: EngineDecision; reasons: string[] }> {
    const spec = this.policy.bundle.spec.dlp;
    const reasons: string[] = [];
    let decision: EngineDecision = "ALLOW";
    const replacements: Array<{ start: number; end: number; replacement: string }> = [];

    for (const finding of findings) {
      const action =
        finding.sensitivity === "SECRET"
          ? spec.secrets
          : finding.sensitivity === "PCI"
            ? spec.pci
            : spec.pii;
      reasons.push(`DLP:${finding.kind}:${action}`);
      if (action === "BLOCK") {
        decision = stronger(decision, "BLOCK");
      } else if (action === "ALERT") {
        decision = stronger(decision, "ALERT");
      } else if (action === "REDACT") {
        decision = stronger(decision, "REDACT");
        replacements.push({
          start: finding.start,
          end: finding.end,
          replacement: `[CORDON:REDACTED:${finding.kind}]`,
        });
      } else if (action === "TOKENIZE") {
        decision = stronger(decision, "TOKENIZE");
        const category: TokenCategory = categoryForFinding(finding);
        const issued = await this.vault.tokenize({
          sessionId,
          plaintext: finding.value,
          category,
        });
        replacements.push({
          start: finding.start,
          end: finding.end,
          replacement: issued.token,
        });
      }
    }

    const nextText =
      replacements.length > 0 ? applySpans(text, replacements) : findings.length > 0 && decision === "BLOCK"
        ? redactFindings(text, findings)
        : text;
    return { text: nextText, decision, reasons };
  }

  private async finalize(params: {
    sessionId: string;
    decision: EngineDecision;
    reasons: readonly string[];
    sanitizedText?: string | undefined;
    dlp: readonly DlpFinding[];
    injection: InspectResult["injection"];
    toolGuard?: InspectResult["toolGuard"] | undefined;
    mcp?: InspectResult["mcp"] | undefined;
    timings: readonly RuleTiming[];
    toolBlocked?: boolean | undefined;
    mcpCritical?: boolean | undefined;
  }): Promise<InspectResult> {
    const taint = await this.taint.get(params.sessionId);
    return this.finalizeSync({
      decision: params.decision,
      reasons: params.reasons,
      sanitizedText: params.sanitizedText,
      dlp: params.dlp,
      injection: params.injection,
      toolGuard: params.toolGuard,
      mcp: params.mcp,
      taint,
      timings: params.timings,
      toolBlocked: params.toolBlocked ?? false,
      mcpCritical: params.mcpCritical ?? false,
    });
  }

  private finalizeSync(params: {
    decision: EngineDecision;
    reasons: readonly string[];
    sanitizedText?: string | undefined;
    dlp: readonly DlpFinding[];
    injection: InspectResult["injection"];
    toolGuard?: InspectResult["toolGuard"] | undefined;
    mcp?: InspectResult["mcp"] | undefined;
    taint: InspectResult["taint"];
    timings: readonly RuleTiming[];
    toolBlocked: boolean;
    mcpCritical: boolean;
  }): InspectResult {
    const canaryHit = params.reasons.includes("CANARY_EXFILTRATION");
    const risk = scoreRisk({
      injectionScore: params.injection.score,
      dlpSecretCount: params.dlp.filter((item) => item.sensitivity === "SECRET").length,
      dlpPiiCount: params.dlp.filter((item) => item.sensitivity !== "SECRET").length,
      toolBlocked: params.toolBlocked,
      taintEscalated: params.reasons.includes("TAINT_EXFILTRATION"),
      canaryHit,
      mcpCritical: params.mcpCritical,
    });
    const enforced = params.decision;
    const shadowed = applyShadow(enforced, this.policy.bundle.spec.enforcement);
    return {
      decision: shadowed,
      enforcedDecision: enforced,
      reasons: [...new Set(params.reasons)],
      sanitizedText: params.sanitizedText,
      dlp: params.dlp,
      injection: params.injection,
      toolGuard: params.toolGuard,
      mcp: params.mcp,
      taint: params.taint,
      risk,
      timings: params.timings,
      owaspLlm: params.injection.owaspLlm,
      mitreAtlas: params.injection.mitreAtlas,
    };
  }

  private timed<T>(timings: RuleTiming[], rule: string, fn: () => T): T {
    const start = performance.now();
    const value = fn();
    timings.push({ rule, durationMs: Number((performance.now() - start).toFixed(3)) });
    return value;
  }

  private async timedAsync<T>(
    timings: RuleTiming[],
    rule: string,
    fn: () => Promise<T>,
  ): Promise<T> {
    const start = performance.now();
    const value = await fn();
    timings.push({ rule, durationMs: Number((performance.now() - start).toFixed(3)) });
    return value;
  }
}

function stronger(current: EngineDecision, next: EngineDecision): EngineDecision {
  const rank: Record<EngineDecision, number> = {
    ALLOW: 0,
    ALERT: 1,
    REDACT: 2,
    TOKENIZE: 3,
    WOULD_BLOCK: 4,
    REQUIRE_APPROVAL: 5,
    BLOCK: 6,
  };
  return rank[next] > rank[current] ? next : current;
}

function applyShadow(
  decision: EngineDecision,
  enforcement: "shadow" | "enforce",
): EngineDecision {
  if (enforcement === "enforce") {
    return decision;
  }
  if (decision === "BLOCK" || decision === "REQUIRE_APPROVAL") {
    return "WOULD_BLOCK";
  }
  return decision;
}
