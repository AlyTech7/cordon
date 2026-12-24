import { detectSensitiveData } from "./detectors.js";
import type { DlpFinding, DlpScanResult } from "./types.js";

export function scanDlp(text: string): DlpScanResult {
  return { findings: detectSensitiveData(text) };
}

export function applySpans(
  text: string,
  replacements: ReadonlyArray<{ start: number; end: number; replacement: string }>,
): string {
  const ordered = [...replacements].sort((a, b) => b.start - a.start);
  let output = text;
  for (const span of ordered) {
    output = `${output.slice(0, span.start)}${span.replacement}${output.slice(span.end)}`;
  }
  return output;
}

export function redactFindings(text: string, findings: readonly DlpFinding[]): string {
  return applySpans(
    text,
    findings.map((item) => ({
      start: item.start,
      end: item.end,
      replacement: `[CORDON:REDACTED:${item.kind}]`,
    })),
  );
}
