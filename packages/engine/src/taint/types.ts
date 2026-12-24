export const TAINT_LABELS = [
  "TRUSTED_SYSTEM",
  "TRUSTED_USER",
  "UNTRUSTED_EXTERNAL",
  "SENSITIVE_SECRET",
  "SENSITIVE_PII",
] as const;

export type TaintLabel = (typeof TAINT_LABELS)[number];

export interface TaintTransition {
  readonly atMs: number;
  readonly source: string;
  readonly added: readonly TaintLabel[];
  readonly labels: readonly TaintLabel[];
}

export interface SessionTaintState {
  readonly sessionId: string;
  readonly labels: readonly TaintLabel[];
  readonly quarantined: boolean;
  readonly transitions: readonly TaintTransition[];
}

export interface TaintStore {
  get(sessionId: string): Promise<SessionTaintState | undefined>;
  put(state: SessionTaintState): Promise<void>;
  delete(sessionId: string): Promise<void>;
}
