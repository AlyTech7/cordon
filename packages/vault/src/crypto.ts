import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";

import { VaultIntegrityError, VaultKeyError } from "./errors.js";
import type { EncryptedRecord, TokenCategory } from "./types.js";

const ALGORITHM = "aes-256-gcm" as const;
const KEY_LENGTH = 32;
const IV_LENGTH = 12;
const TAG_LENGTH = 16;

export function assertVaultKey(key: Buffer): void {
  if (key.length !== KEY_LENGTH) {
    throw new VaultKeyError(
      `AES-256-GCM requires a 32-byte key, received ${key.length} bytes`,
    );
  }
}

export function decodeVaultKey(raw: string): Buffer {
  const trimmed = raw.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, "hex");
  }
  const decoded = Buffer.from(trimmed, "base64");
  if (decoded.length === KEY_LENGTH) {
    return decoded;
  }
  throw new VaultKeyError(
    "Vault key must be 32 bytes encoded as 64 hex characters or standard base64",
  );
}

export function generateVaultKey(): Buffer {
  return randomBytes(KEY_LENGTH);
}

function aad(sessionId: string, category: TokenCategory, tokenId: string): Buffer {
  return Buffer.from(`cordon.vault.v1|${sessionId}|${category}|${tokenId}`, "utf8");
}

export function encryptSecret(params: {
  readonly key: Buffer;
  readonly plaintext: string;
  readonly sessionId: string;
  readonly category: TokenCategory;
  readonly tokenId: string;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
}): EncryptedRecord {
  assertVaultKey(params.key);
  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv(ALGORITHM, params.key, iv, {
    authTagLength: TAG_LENGTH,
  });
  cipher.setAAD(aad(params.sessionId, params.category, params.tokenId));
  const ciphertext = Buffer.concat([
    cipher.update(params.plaintext, "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return {
    v: 1,
    alg: "AES-256-GCM",
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
    sessionId: params.sessionId,
    category: params.category,
    createdAtMs: params.createdAtMs,
    expiresAtMs: params.expiresAtMs,
  };
}

export function decryptSecret(params: {
  readonly key: Buffer;
  readonly record: EncryptedRecord;
  readonly tokenId: string;
}): string {
  assertVaultKey(params.key);
  if (params.record.v !== 1 || params.record.alg !== "AES-256-GCM") {
    throw new VaultIntegrityError("Unsupported vault record version or algorithm");
  }
  const iv = Buffer.from(params.record.iv, "base64");
  const tag = Buffer.from(params.record.tag, "base64");
  const ciphertext = Buffer.from(params.record.ciphertext, "base64");
  if (iv.length !== IV_LENGTH || tag.length !== TAG_LENGTH) {
    throw new VaultIntegrityError("Vault record IV or authentication tag is malformed");
  }
  try {
    const decipher = createDecipheriv(ALGORITHM, params.key, iv, {
      authTagLength: TAG_LENGTH,
    });
    decipher.setAAD(
      aad(params.record.sessionId, params.record.category, params.tokenId),
    );
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([
      decipher.update(ciphertext),
      decipher.final(),
    ]);
    return plaintext.toString("utf8");
  } catch {
    throw new VaultIntegrityError(
      "AES-256-GCM authentication failed; ciphertext, AAD, or key is invalid",
    );
  }
}

export function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  if (left.length !== right.length) {
    return false;
  }
  return timingSafeEqual(left, right);
}

export function randomTokenId(byteLength: number): string {
  return randomBytes(byteLength).toString("hex");
}
