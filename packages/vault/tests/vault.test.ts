import { describe, expect, it } from "vitest";

import {
  decodeVaultKey,
  decryptSecret,
  encryptSecret,
  generateVaultKey,
  MemoryTokenStore,
  TokenVault,
  VaultAuthorizationError,
  VaultIntegrityError,
  VaultKeyError,
  VaultTokenNotFoundError,
} from "../src/index.js";

function vaultWithClock(clock: { now: () => number }): TokenVault {
  return new TokenVault({
    key: generateVaultKey(),
    clock,
    defaultTtlMs: 1_000,
  });
}

describe("AES-256-GCM vault crypto", () => {
  it("round-trips plaintext and binds AAD to session, category, and token id", () => {
    const key = generateVaultKey();
    const record = encryptSecret({
      key,
      plaintext: "4111111111111111",
      sessionId: "sess-a",
      category: "PCI",
      tokenId: "a9f3c1",
      createdAtMs: 1,
      expiresAtMs: 2,
    });
    expect(record.alg).toBe("AES-256-GCM");
    expect(decryptSecret({ key, record, tokenId: "a9f3c1" })).toBe(
      "4111111111111111",
    );
    expect(() => decryptSecret({ key, record, tokenId: "ffffff" })).toThrow(
      VaultIntegrityError,
    );
  });

  it("fails closed when ciphertext is tampered", () => {
    const key = generateVaultKey();
    const record = encryptSecret({
      key,
      plaintext: "secret-value",
      sessionId: "sess-a",
      category: "SECRET",
      tokenId: "abc123",
      createdAtMs: 1,
      expiresAtMs: 2,
    });
    const tampered = {
      ...record,
      ciphertext: Buffer.from("tampered-bytes").toString("base64"),
    };
    expect(() =>
      decryptSecret({ key, record: tampered, tokenId: "abc123" }),
    ).toThrow(VaultIntegrityError);
  });

  it("rejects keys that are not 32 bytes", () => {
    expect(() => decodeVaultKey("short")).toThrow(VaultKeyError);
    expect(() => new TokenVault({ key: Buffer.alloc(16) })).toThrow(VaultKeyError);
  });

  it("accepts hex and base64 encoded 32-byte keys", () => {
    const key = generateVaultKey();
    expect(decodeVaultKey(key.toString("hex")).equals(key)).toBe(true);
    expect(decodeVaultKey(key.toString("base64")).equals(key)).toBe(true);
  });
});

describe("TokenVault tokenization and re-hydration", () => {
  it("issues CORDON tokens and rehydrates only when authorized", async () => {
    const vault = new TokenVault({ key: generateVaultKey() });
    const issued = await vault.tokenize({
      sessionId: "session-1",
      plaintext: "user@example.com",
      category: "PII",
    });
    expect(issued.token).toMatch(/^\[CORDON:PII:[0-9a-f]{6}\]$/);
    await expect(
      vault.rehydrate(`contact ${issued.token}`, {
        sessionId: "session-1",
        authorized: false,
      }),
    ).rejects.toBeInstanceOf(VaultAuthorizationError);

    const restored = await vault.rehydrate(`contact ${issued.token}`, {
      sessionId: "session-1",
      authorized: true,
    });
    expect(restored).toBe("contact user@example.com");
  });

  it("isolates tokens by session", async () => {
    const vault = new TokenVault({ key: generateVaultKey() });
    const issued = await vault.tokenize({
      sessionId: "session-a",
      plaintext: "AKIAIOSFODNN7EXAMPLE",
      category: "SECRET",
    });
    await expect(
      vault.reveal("session-b", issued.token, true),
    ).rejects.toBeInstanceOf(VaultTokenNotFoundError);
  });

  it("expires tokens after TTL", async () => {
    let now = 10_000;
    const vault = vaultWithClock({ now: () => now });
    const issued = await vault.tokenize({
      sessionId: "session-ttl",
      plaintext: "expired-secret",
      category: "SECRET",
      ttlMs: 500,
    });
    now = 10_600;
    await expect(
      vault.reveal("session-ttl", issued.token, true),
    ).rejects.toBeInstanceOf(VaultTokenNotFoundError);
  });

  it("revokes every token for a quarantined session", async () => {
    const store = new MemoryTokenStore();
    const vault = new TokenVault({ key: generateVaultKey(), store });
    const first = await vault.tokenize({
      sessionId: "sess-q",
      plaintext: "one",
      category: "PII",
    });
    await vault.tokenize({
      sessionId: "sess-q",
      plaintext: "two",
      category: "PII",
    });
    const removed = await vault.revokeSession("sess-q");
    expect(removed).toBe(2);
    await expect(
      vault.reveal("sess-q", first.token, true),
    ).rejects.toBeInstanceOf(VaultTokenNotFoundError);
  });

  it("allocates unique token ids within a session", async () => {
    const vault = new TokenVault({ key: generateVaultKey() });
    const tokens = new Set<string>();
    for (let i = 0; i < 40; i += 1) {
      const issued = await vault.tokenize({
        sessionId: "sess-unique",
        plaintext: `value-${i}`,
        category: "PII",
      });
      tokens.add(issued.tokenId);
    }
    expect(tokens.size).toBe(40);
  });
});
