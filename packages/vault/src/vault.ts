import {
  assertVaultKey,
  decryptSecret,
  encryptSecret,
  randomTokenId,
  safeEqual,
} from "./crypto.js";
import {
  VaultAuthorizationError,
  VaultError,
  VaultTokenNotFoundError,
} from "./errors.js";
import { MemoryTokenStore, vaultStorageKey } from "./store.js";
import { formatToken, parseToken, TOKEN_PATTERN } from "./token.js";
import type {
  RehydrateOptions,
  TokenizeInput,
  TokenizeResult,
  TokenStore,
  TokenVaultOptions,
  VaultClock,
} from "./types.js";

const DEFAULT_TTL_MS = 15 * 60 * 1000;
const DEFAULT_TOKEN_ID_BYTES = 3;
const MAX_TOKEN_ID_ATTEMPTS = 16;

export class TokenVault {
  private readonly key: Buffer;
  private readonly store: TokenStore;
  private readonly defaultTtlMs: number;
  private readonly clock: VaultClock;
  private readonly tokenIdBytes: number;

  constructor(options: TokenVaultOptions) {
    assertVaultKey(options.key);
    this.key = Buffer.from(options.key);
    this.clock = options.clock ?? { now: () => Date.now() };
    this.store = options.store ?? new MemoryTokenStore(this.clock);
    this.defaultTtlMs = options.defaultTtlMs ?? DEFAULT_TTL_MS;
    this.tokenIdBytes = options.tokenIdBytes ?? DEFAULT_TOKEN_ID_BYTES;
    if (this.defaultTtlMs <= 0) {
      throw new VaultError("VAULT_TTL_INVALID", "defaultTtlMs must be positive");
    }
    if (this.tokenIdBytes < 3 || this.tokenIdBytes > 16) {
      throw new VaultError(
        "VAULT_TOKEN_ID_INVALID",
        "tokenIdBytes must be between 3 and 16",
      );
    }
  }

  async tokenize(input: TokenizeInput): Promise<TokenizeResult> {
    if (input.sessionId.length === 0) {
      throw new VaultError("VAULT_SESSION_INVALID", "sessionId is required");
    }
    if (input.plaintext.length === 0) {
      throw new VaultError("VAULT_PLAINTEXT_EMPTY", "plaintext must not be empty");
    }
    const ttlMs = input.ttlMs ?? this.defaultTtlMs;
    if (ttlMs <= 0) {
      throw new VaultError("VAULT_TTL_INVALID", "ttlMs must be positive");
    }

    const createdAtMs = this.clock.now();
    const expiresAtMs = createdAtMs + ttlMs;
    const tokenId = await this.allocateTokenId(input.sessionId);
    const record = encryptSecret({
      key: this.key,
      plaintext: input.plaintext,
      sessionId: input.sessionId,
      category: input.category,
      tokenId,
      createdAtMs,
      expiresAtMs,
    });
    await this.store.put(vaultStorageKey(input.sessionId, tokenId), record);
    return {
      token: formatToken(input.category, tokenId),
      tokenId,
      category: input.category,
      expiresAtMs,
    };
  }

  async reveal(sessionId: string, token: string, authorized: boolean): Promise<string> {
    if (!authorized) {
      throw new VaultAuthorizationError(
        "Re-hydration requires an authorized caller",
      );
    }
    const parsed = parseToken(token);
    if (parsed === undefined) {
      throw new VaultError("VAULT_TOKEN_MALFORMED", `Malformed token: ${token}`);
    }
    const record = await this.store.get(vaultStorageKey(sessionId, parsed.tokenId));
    if (record === undefined) {
      throw new VaultTokenNotFoundError(token);
    }
    if (!safeEqual(record.sessionId, sessionId)) {
      throw new VaultAuthorizationError("Token is bound to a different session");
    }
    if (record.category !== parsed.category) {
      throw new VaultTokenNotFoundError(token);
    }
    return decryptSecret({
      key: this.key,
      record,
      tokenId: parsed.tokenId,
    });
  }

  async rehydrate(text: string, options: RehydrateOptions): Promise<string> {
    if (!options.authorized) {
      throw new VaultAuthorizationError(
        "Re-hydration requires an authorized caller",
      );
    }
    const matches = [...text.matchAll(new RegExp(TOKEN_PATTERN.source, "g"))];
    if (matches.length === 0) {
      return text;
    }
    let output = text;
    for (const match of matches) {
      const token = match[0];
      const plaintext = await this.reveal(options.sessionId, token, true);
      output = output.replaceAll(token, plaintext);
    }
    return output;
  }

  async revokeSession(sessionId: string): Promise<number> {
    const prefix = `cordon:vault:${sessionId}:`;
    const keys = await this.store.keys();
    let removed = 0;
    for (const key of keys) {
      if (key.startsWith(prefix)) {
        await this.store.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  private async allocateTokenId(sessionId: string): Promise<string> {
    for (let attempt = 0; attempt < MAX_TOKEN_ID_ATTEMPTS; attempt += 1) {
      const tokenId = randomTokenId(this.tokenIdBytes);
      const existing = await this.store.get(vaultStorageKey(sessionId, tokenId));
      if (existing === undefined) {
        return tokenId;
      }
    }
    throw new VaultError(
      "VAULT_TOKEN_ID_EXHAUSTED",
      "Unable to allocate a unique token identifier",
    );
  }
}
