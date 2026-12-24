import type { TokenCategory } from "./types.js";
import { TOKEN_CATEGORIES } from "./types.js";

export const TOKEN_PATTERN =
  /\[CORDON:(PII|SECRET|PCI|CREDENTIAL):([0-9a-f]+)\]/g;

export function formatToken(category: TokenCategory, tokenId: string): string {
  return `[CORDON:${category}:${tokenId}]`;
}

export function parseToken(
  token: string,
): { category: TokenCategory; tokenId: string } | undefined {
  const match = /^\[CORDON:(PII|SECRET|PCI|CREDENTIAL):([0-9a-f]+)\]$/.exec(
    token,
  );
  if (match === null || match[1] === undefined || match[2] === undefined) {
    return undefined;
  }
  const category = match[1];
  if (!isTokenCategory(category)) {
    return undefined;
  }
  return { category, tokenId: match[2] };
}

export function isTokenCategory(value: string): value is TokenCategory {
  return (TOKEN_CATEGORIES as readonly string[]).includes(value);
}

export function redactPlaceholder(category: TokenCategory): string {
  return `[CORDON:REDACTED:${category}]`;
}
