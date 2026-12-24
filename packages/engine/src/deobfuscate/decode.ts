const MAX_DECODE_CHARS = 64_000;

export function rot13(input: string): string {
  return input.replace(/[A-Za-z]/g, (char) => {
    const code = char.charCodeAt(0);
    const base = code >= 97 ? 97 : 65;
    return String.fromCharCode(((code - base + 13) % 26) + base);
  });
}

function isMostlyPrintable(input: string): boolean {
  if (input.length === 0) {
    return false;
  }
  let printable = 0;
  for (const char of input) {
    const code = char.charCodeAt(0);
    if (code === 9 || code === 10 || code === 13 || (code >= 32 && code !== 127)) {
      printable += 1;
    }
  }
  return printable / input.length >= 0.85;
}

export function tryDecodeBase64(candidate: string): string | undefined {
  const compact = candidate.replace(/\s+/g, "");
  if (compact.length < 16 || compact.length % 4 !== 0) {
    return undefined;
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(compact) && !/^[A-Za-z0-9_-]+={0,2}$/.test(compact)) {
    return undefined;
  }
  try {
    const buf = Buffer.from(compact, compact.includes("-") || compact.includes("_") ? "base64url" : "base64");
    if (buf.length === 0 || buf.length > MAX_DECODE_CHARS) {
      return undefined;
    }
    const decoded = buf.toString("utf8");
    if (!isMostlyPrintable(decoded) || decoded === candidate) {
      return undefined;
    }
    return decoded;
  } catch {
    return undefined;
  }
}

export function tryDecodeHex(candidate: string): string | undefined {
  const compact = candidate.replace(/\s+/g, "").replace(/^0x/i, "");
  if (compact.length < 16 || compact.length % 2 !== 0) {
    return undefined;
  }
  if (!/^[0-9a-fA-F]+$/.test(compact)) {
    return undefined;
  }
  try {
    const buf = Buffer.from(compact, "hex");
    if (buf.length === 0 || buf.length > MAX_DECODE_CHARS) {
      return undefined;
    }
    const decoded = buf.toString("utf8");
    if (!isMostlyPrintable(decoded)) {
      return undefined;
    }
    return decoded;
  } catch {
    return undefined;
  }
}

export function tryDecodeUrl(input: string): string | undefined {
  if (!/%[0-9a-fA-F]{2}/.test(input)) {
    return undefined;
  }
  try {
    const decoded = decodeURIComponent(input.replace(/\+/g, "%20"));
    if (decoded === input || !isMostlyPrintable(decoded)) {
      return undefined;
    }
    return decoded;
  } catch {
    return undefined;
  }
}

export function extractEncodedCandidates(input: string): string[] {
  const found = new Set<string>();
  const base64 = input.match(/[A-Za-z0-9+/_-]{16,}={0,2}/g) ?? [];
  for (const item of base64) {
    found.add(item);
  }
  const hex = input.match(/(?:0x)?[0-9a-fA-F]{16,}/g) ?? [];
  for (const item of hex) {
    found.add(item);
  }
  return [...found];
}
