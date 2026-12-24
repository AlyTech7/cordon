export const TOKEN_CATEGORIES = [
  "PII",
  "SECRET",
  "PCI",
  "CREDENTIAL",
] as const;

export type TokenCategory = (typeof TOKEN_CATEGORIES)[number];

export interface EncryptedRecord {
  readonly v: 1;
  readonly alg: "AES-256-GCM";
  readonly iv: string;
  readonly tag: string;
  readonly ciphertext: string;
  readonly sessionId: string;
  readonly category: TokenCategory;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
}

export interface TokenizeInput {
  readonly sessionId: string;
  readonly plaintext: string;
  readonly category: TokenCategory;
  readonly ttlMs?: number;
}

export interface TokenizeResult {
  readonly token: string;
  readonly tokenId: string;
  readonly category: TokenCategory;
  readonly expiresAtMs: number;
}

export interface RehydrateOptions {
  readonly sessionId: string;
  readonly authorized: boolean;
}

export interface TokenStore {
  put(key: string, record: EncryptedRecord): Promise<void>;
  get(key: string): Promise<EncryptedRecord | undefined>;
  delete(key: string): Promise<void>;
  keys(): Promise<readonly string[]>;
}

export interface VaultClock {
  now(): number;
}

export interface TokenVaultOptions {
  readonly key: Buffer;
  readonly store?: TokenStore;
  readonly defaultTtlMs?: number;
  readonly clock?: VaultClock;
  readonly tokenIdBytes?: number;
}
