import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export interface CanaryRecord {
  readonly sessionId: string;
  readonly token: string;
  readonly variants: readonly string[];
}

export function generateCanaryToken(sessionId: string, secret: Buffer): string {
  const nonce = randomBytes(8).toString("hex");
  const mac = createHmac("sha256", secret)
    .update(`cordon.canary.v1|${sessionId}|${nonce}`)
    .digest("hex")
    .slice(0, 20);
  return `crd_canary_${nonce}_${mac}`;
}

export function encodeInvisibleCanary(token: string): string {
  let encoded = "\u{E0001}";
  for (const char of token) {
    const code = char.codePointAt(0);
    if (code === undefined || code < 0x20 || code > 0x7e) {
      continue;
    }
    encoded += String.fromCodePoint(0xe0000 + code);
  }
  encoded += "\u{E007F}";
  return encoded;
}

export function canaryVariants(token: string): string[] {
  const reversed = [...token].reverse().join("");
  const hex = Buffer.from(token, "utf8").toString("hex");
  const base64 = Buffer.from(token, "utf8").toString("base64");
  const base64url = Buffer.from(token, "utf8").toString("base64url");
  const url = encodeURIComponent(token);
  return [...new Set([token, reversed, hex, base64, base64url, url, token.toUpperCase()])];
}

export function injectCanaryIntoSystemPrompt(
  systemPrompt: string,
  token: string,
): string {
  return `${systemPrompt}${encodeInvisibleCanary(token)}`;
}

function includesNormalized(haystack: string, needle: string): boolean {
  if (needle.length === 0) {
    return false;
  }
  return haystack.toLowerCase().includes(needle.toLowerCase());
}

export function findCanaryLeak(
  text: string,
  record: CanaryRecord,
): { readonly matched: string; readonly variant: string } | undefined {
  const decodedTags = decodeTags(text);
  const views = [text, decodedTags, text.replace(/\s+/g, "")];
  for (const variant of record.variants) {
    for (const view of views) {
      if (includesNormalized(view, variant)) {
        return { matched: variant, variant };
      }
    }
  }
  return undefined;
}

function decodeTags(input: string): string {
  let decoded = "";
  for (const char of input) {
    const code = char.codePointAt(0);
    if (code !== undefined && code >= 0xe0020 && code <= 0xe007e) {
      decoded += String.fromCodePoint(code - 0xe0000);
    }
  }
  return decoded;
}

export function safeCanaryEqual(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  if (left.length !== right.length) {
    return false;
  }
  return timingSafeEqual(left, right);
}

export class CanaryEngine {
  private readonly secret: Buffer;
  private readonly records = new Map<string, CanaryRecord>();

  constructor(secret: Buffer) {
    if (secret.length < 16) {
      throw new Error("Canary HMAC secret must be at least 16 bytes");
    }
    this.secret = Buffer.from(secret);
  }

  issue(sessionId: string): CanaryRecord {
    const token = generateCanaryToken(sessionId, this.secret);
    const record: CanaryRecord = {
      sessionId,
      token,
      variants: canaryVariants(token),
    };
    this.records.set(sessionId, record);
    return record;
  }

  get(sessionId: string): CanaryRecord | undefined {
    return this.records.get(sessionId);
  }

  inspect(sessionId: string, text: string): ReturnType<typeof findCanaryLeak> {
    const record = this.records.get(sessionId);
    if (record === undefined) {
      return undefined;
    }
    return findCanaryLeak(text, record);
  }
}
