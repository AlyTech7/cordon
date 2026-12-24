import { randomUUID } from "node:crypto";

export type HitlStatus = "PENDING" | "APPROVED" | "DENIED" | "EXPIRED";

export interface HitlTicket {
  readonly id: string;
  readonly sessionId: string;
  readonly agentId: string;
  readonly toolName: string;
  readonly arguments: unknown;
  readonly reasons: readonly string[];
  readonly riskScore: number;
  readonly createdAt: string;
  readonly expiresAt: string;
  status: HitlStatus;
  resolvedAt?: string;
}

interface Waiter {
  resolve: (ticket: HitlTicket) => void;
}

export class HitlMachine {
  private readonly tickets = new Map<string, HitlTicket>();
  private readonly waiters = new Map<string, Waiter[]>();

  create(input: {
    sessionId: string;
    agentId: string;
    toolName: string;
    arguments?: unknown;
    reasons: readonly string[];
    riskScore: number;
    ttlMs?: number;
  }): HitlTicket {
    const now = Date.now();
    const ticket: HitlTicket = {
      id: randomUUID(),
      sessionId: input.sessionId,
      agentId: input.agentId,
      toolName: input.toolName,
      arguments: input.arguments,
      reasons: [...input.reasons],
      riskScore: input.riskScore,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + (input.ttlMs ?? 60_000)).toISOString(),
      status: "PENDING",
    };
    this.tickets.set(ticket.id, ticket);
    return ticket;
  }

  get(id: string): HitlTicket | undefined {
    const ticket = this.tickets.get(id);
    if (ticket === undefined) {
      return undefined;
    }
    if (ticket.status === "PENDING" && Date.parse(ticket.expiresAt) <= Date.now()) {
      ticket.status = "EXPIRED";
      ticket.resolvedAt = new Date().toISOString();
      this.notify(ticket);
    }
    return ticket;
  }

  listPending(): HitlTicket[] {
    return [...this.tickets.values()]
      .map((ticket) => this.get(ticket.id))
      .filter((ticket): ticket is HitlTicket => ticket !== undefined && ticket.status === "PENDING");
  }

  approve(id: string): HitlTicket {
    return this.resolve(id, "APPROVED");
  }

  deny(id: string): HitlTicket {
    return this.resolve(id, "DENIED");
  }

  wait(id: string, timeoutMs: number): Promise<HitlTicket> {
    const current = this.get(id);
    if (current === undefined) {
      return Promise.reject(new Error("HITL ticket not found"));
    }
    if (current.status !== "PENDING") {
      return Promise.resolve(current);
    }
    return new Promise<HitlTicket>((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error("HITL wait timed out"));
      }, timeoutMs);
      const waiter: Waiter = {
        resolve: (ticket) => {
          clearTimeout(timer);
          resolve(ticket);
        },
      };
      const list = this.waiters.get(id) ?? [];
      list.push(waiter);
      this.waiters.set(id, list);
    });
  }

  private resolve(id: string, status: "APPROVED" | "DENIED"): HitlTicket {
    const ticket = this.get(id);
    if (ticket === undefined) {
      throw new Error("HITL ticket not found");
    }
    if (ticket.status !== "PENDING") {
      throw new Error(`HITL ticket is ${ticket.status}`);
    }
    ticket.status = status;
    ticket.resolvedAt = new Date().toISOString();
    this.notify(ticket);
    return ticket;
  }

  private notify(ticket: HitlTicket): void {
    const waiters = this.waiters.get(ticket.id) ?? [];
    this.waiters.delete(ticket.id);
    for (const waiter of waiters) {
      waiter.resolve(ticket);
    }
  }
}
