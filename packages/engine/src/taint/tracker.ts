import type {
  SessionTaintState,
  TaintLabel,
  TaintStore,
  TaintTransition,
} from "./types.js";

export class MemoryTaintStore implements TaintStore {
  private readonly sessions = new Map<string, SessionTaintState>();

  async get(sessionId: string): Promise<SessionTaintState | undefined> {
    return this.sessions.get(sessionId);
  }

  async put(state: SessionTaintState): Promise<void> {
    this.sessions.set(state.sessionId, state);
  }

  async delete(sessionId: string): Promise<void> {
    this.sessions.delete(sessionId);
  }
}

function uniqueLabels(labels: readonly TaintLabel[]): TaintLabel[] {
  return [...new Set(labels)];
}

export class TaintTracker {
  private readonly store: TaintStore;
  private readonly clock: { now(): number };

  constructor(
    store: TaintStore = new MemoryTaintStore(),
    clock: { now(): number } = { now: () => Date.now() },
  ) {
    this.store = store;
    this.clock = clock;
  }

  async get(sessionId: string): Promise<SessionTaintState> {
    const existing = await this.store.get(sessionId);
    if (existing !== undefined) {
      return existing;
    }
    const fresh: SessionTaintState = {
      sessionId,
      labels: [],
      quarantined: false,
      transitions: [],
    };
    await this.store.put(fresh);
    return fresh;
  }

  async addLabels(
    sessionId: string,
    source: string,
    labels: readonly TaintLabel[],
  ): Promise<SessionTaintState> {
    const current = await this.get(sessionId);
    const added = labels.filter((label) => !current.labels.includes(label));
    const nextLabels = uniqueLabels([...current.labels, ...labels]);
    const transition: TaintTransition = {
      atMs: this.clock.now(),
      source,
      added,
      labels: nextLabels,
    };
    const next: SessionTaintState = {
      sessionId,
      labels: nextLabels,
      quarantined: current.quarantined,
      transitions: [...current.transitions, transition],
    };
    await this.store.put(next);
    return next;
  }

  async quarantine(sessionId: string, source: string): Promise<SessionTaintState> {
    const current = await this.get(sessionId);
    const next: SessionTaintState = {
      sessionId,
      labels: current.labels,
      quarantined: true,
      transitions: [
        ...current.transitions,
        {
          atMs: this.clock.now(),
          source,
          added: [],
          labels: current.labels,
        },
      ],
    };
    await this.store.put(next);
    return next;
  }

  hasUntrustedPlusSensitive(state: SessionTaintState): boolean {
    const untrusted = state.labels.includes("UNTRUSTED_EXTERNAL");
    const sensitive =
      state.labels.includes("SENSITIVE_SECRET") ||
      state.labels.includes("SENSITIVE_PII");
    return untrusted && sensitive;
  }
}
