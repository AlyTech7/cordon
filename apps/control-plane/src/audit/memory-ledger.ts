import { randomUUID } from "node:crypto";

import { eventHash, GENESIS_HASH } from "./hash.js";
import type {
  AuditEvent,
  AuditEventInput,
  AuditLedger,
  AuditVerifyResult,
} from "./types.js";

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

export class MemoryAuditLedger implements AuditLedger {
  private readonly events: AuditEvent[] = [];
  private writeChain: Promise<void> = Promise.resolve();

  async append(input: AuditEventInput): Promise<AuditEvent> {
    let release: () => void = () => undefined;
    const previous = this.writeChain;
    this.writeChain = new Promise<void>((resolve) => {
      release = resolve;
    });
    await previous;
    try {
      return this.appendUnlocked(input);
    } finally {
      release();
    }
  }

  private appendUnlocked(input: AuditEventInput): AuditEvent {
    const prev = this.events[this.events.length - 1];
    const prevHash = prev?.eventHash ?? GENESIS_HASH;
    const unsigned = {
      id: randomUUID(),
      seq: this.events.length + 1,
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
    const event: AuditEvent = { ...unsigned, prevHash, eventHash: hash };
    this.events.push(event);
    return event;
  }

  async list(limit = 200): Promise<readonly AuditEvent[]> {
    return this.events.slice(-limit);
  }

  async verify(): Promise<AuditVerifyResult> {
    let prevHash = GENESIS_HASH;
    for (const event of this.events) {
      if (event.prevHash !== prevHash) {
        return {
          ok: false,
          length: this.events.length,
          brokenAtSeq: event.seq,
          reason: "prev_hash mismatch",
        };
      }
      const expected = eventHash(event.prevHash, payloadOf(event));
      if (expected !== event.eventHash) {
        return {
          ok: false,
          length: this.events.length,
          brokenAtSeq: event.seq,
          reason: "event_hash mismatch",
        };
      }
      prevHash = event.eventHash;
    }
    return { ok: true, length: this.events.length };
  }

  tamperForTest(seq: number): void {
    const event = this.events[seq - 1];
    if (event === undefined) {
      return;
    }
    this.events[seq - 1] = { ...event, decision: "TAMPERED" };
  }
}
