import type { EncryptedRecord, TokenStore, VaultClock } from "./types.js";

interface StoredEntry {
  readonly record: EncryptedRecord;
}

export class MemoryTokenStore implements TokenStore {
  private readonly entries = new Map<string, StoredEntry>();
  private readonly clock: VaultClock;

  constructor(clock: VaultClock = { now: () => Date.now() }) {
    this.clock = clock;
  }

  async put(key: string, record: EncryptedRecord): Promise<void> {
    this.entries.set(key, { record });
  }

  async get(key: string): Promise<EncryptedRecord | undefined> {
    const entry = this.entries.get(key);
    if (entry === undefined) {
      return undefined;
    }
    if (entry.record.expiresAtMs <= this.clock.now()) {
      this.entries.delete(key);
      return undefined;
    }
    return entry.record;
  }

  async delete(key: string): Promise<void> {
    this.entries.delete(key);
  }

  async keys(): Promise<readonly string[]> {
    await this.purgeExpired();
    return [...this.entries.keys()];
  }

  async purgeExpired(): Promise<number> {
    const now = this.clock.now();
    let removed = 0;
    for (const [key, entry] of this.entries) {
      if (entry.record.expiresAtMs <= now) {
        this.entries.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  size(): number {
    return this.entries.size;
  }
}

export function vaultStorageKey(sessionId: string, tokenId: string): string {
  return `cordon:vault:${sessionId}:${tokenId}`;
}
