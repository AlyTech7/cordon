import type { AuditEvent } from "./types.js";

export function toJsonl(events: readonly AuditEvent[]): string {
  return events.map((event) => JSON.stringify(event)).join("\n") + (events.length > 0 ? "\n" : "");
}

function cefEscape(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/=/g, "\\=").replace(/\n/g, "\\n");
}

export function toCef(events: readonly AuditEvent[]): string {
  return events
    .map((event) => {
      const severity = event.decision === "BLOCK" || event.decision === "WOULD_BLOCK" ? 8 : 3;
      const extensions = [
        `externalId=${cefEscape(event.id)}`,
        `cs1Label=sessionId`,
        `cs1=${cefEscape(event.sessionId)}`,
        `cs2Label=decision`,
        `cs2=${cefEscape(event.decision)}`,
        `cs3Label=route`,
        `cs3=${cefEscape(event.route)}`,
        `cn1Label=riskScore`,
        `cn1=${event.riskScore}`,
        `msg=${cefEscape(event.reasons.join(","))}`,
      ].join(" ");
      return `CEF:0|Cordon|ControlPlane|0.1.0|${event.decision}|Cordon audit event|${severity}|${extensions}`;
    })
    .join("\n")
    .concat(events.length > 0 ? "\n" : "");
}
