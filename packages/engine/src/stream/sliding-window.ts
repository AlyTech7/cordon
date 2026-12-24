import type { CanaryEngine } from "../canary/engine.js";
import { scanDlp } from "../dlp/scanner.js";
import { scoreInjection } from "../injection/scorer.js";

export interface StreamInspectDecision {
  readonly action: "PASS" | "REDACT" | "ABORT";
  readonly sanitizedChunk: string;
  readonly reasons: readonly string[];
}

export interface SlidingWindowOptions {
  readonly overlapChars: number;
  readonly sessionId: string;
  readonly canary?: CanaryEngine;
  readonly abortOnSecret: boolean;
}

export class SlidingWindowInspector {
  private readonly overlapChars: number;
  private readonly sessionId: string;
  private readonly canary: CanaryEngine | undefined;
  private readonly abortOnSecret: boolean;
  private pending = "";

  constructor(options: SlidingWindowOptions) {
    this.overlapChars = Math.max(1, options.overlapChars);
    this.sessionId = options.sessionId;
    this.canary = options.canary;
    this.abortOnSecret = options.abortOnSecret;
  }

  push(chunk: string): StreamInspectDecision {
    this.pending += chunk;
    const inspected = this.inspect(this.pending);
    if (inspected.action === "ABORT") {
      return { action: "ABORT", sanitizedChunk: "", reasons: inspected.reasons };
    }
    if (this.pending.length <= this.overlapChars) {
      return { action: inspected.action, sanitizedChunk: "", reasons: inspected.reasons };
    }
    const emitLength = this.pending.length - this.overlapChars;
    const emitRaw = this.pending.slice(0, emitLength);
    this.pending = this.pending.slice(emitLength);
    const sanitized = this.sanitize(emitRaw, inspected.findings, 0);
    return {
      action: sanitized === emitRaw ? inspected.action : "REDACT",
      sanitizedChunk: sanitized,
      reasons: inspected.reasons,
    };
  }

  flush(): StreamInspectDecision {
    const inspected = this.inspect(this.pending);
    if (inspected.action === "ABORT") {
      this.pending = "";
      return { action: "ABORT", sanitizedChunk: "", reasons: inspected.reasons };
    }
    const sanitized = this.sanitize(this.pending, inspected.findings, 0);
    this.pending = "";
    return {
      action: sanitized.length === 0 || sanitized === inspected.text ? inspected.action : "REDACT",
      sanitizedChunk: sanitized,
      reasons: inspected.reasons,
    };
  }

  private inspect(text: string): {
    action: "PASS" | "REDACT" | "ABORT";
    reasons: string[];
    findings: ReadonlyArray<{ start: number; end: number; kind: string }>;
    text: string;
  } {
    const reasons: string[] = [];
    const canaryHit = this.canary?.inspect(this.sessionId, text);
    if (canaryHit !== undefined) {
      return { action: "ABORT", reasons: ["CANARY_EXFILTRATION"], findings: [], text };
    }
    const injection = scoreInjection(text, "llm_egress");
    if (injection.score >= 80) {
      return { action: "ABORT", reasons: ["STREAM_INJECTION"], findings: [], text };
    }
    const dlp = scanDlp(text);
    if (dlp.findings.length === 0) {
      return { action: "PASS", reasons, findings: [], text };
    }
    reasons.push(...dlp.findings.map((item) => `DLP:${item.kind}`));
    if (this.abortOnSecret && dlp.findings.some((item) => item.sensitivity === "SECRET")) {
      return { action: "ABORT", reasons, findings: dlp.findings, text };
    }
    return { action: "REDACT", reasons, findings: dlp.findings, text };
  }

  private sanitize(
    text: string,
    findings: ReadonlyArray<{ start: number; end: number; kind: string }>,
    offset: number,
  ): string {
    const local = findings
      .map((finding) => ({
        start: finding.start - offset,
        end: finding.end - offset,
        kind: finding.kind,
      }))
      .filter((finding) => finding.end > 0 && finding.start < text.length)
      .map((finding) => ({
        start: Math.max(0, finding.start),
        end: Math.min(text.length, finding.end),
        kind: finding.kind,
      }))
      .filter((finding) => finding.end > finding.start)
      .sort((a, b) => b.start - a.start);
    let output = text;
    for (const finding of local) {
      output = `${output.slice(0, finding.start)}[CORDON:REDACTED:${finding.kind}]${output.slice(finding.end)}`;
    }
    return output;
  }
}

export function inspectAssembledStream(chunks: readonly string[], options: SlidingWindowOptions): {
  readonly aborted: boolean;
  readonly output: string;
  readonly reasons: readonly string[];
} {
  const inspector = new SlidingWindowInspector(options);
  let output = "";
  const reasons: string[] = [];
  for (const chunk of chunks) {
    const decision = inspector.push(chunk);
    reasons.push(...decision.reasons);
    if (decision.action === "ABORT") {
      return { aborted: true, output, reasons: [...new Set(reasons)] };
    }
    output += decision.sanitizedChunk;
  }
  const flushed = inspector.flush();
  reasons.push(...flushed.reasons);
  if (flushed.action === "ABORT") {
    return { aborted: true, output, reasons: [...new Set(reasons)] };
  }
  output += flushed.sanitizedChunk;
  return { aborted: false, output, reasons: [...new Set(reasons)] };
}
