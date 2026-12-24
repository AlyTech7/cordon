const IBAN_LENGTHS: Readonly<Record<string, number>> = {
  AL: 28,
  AD: 24,
  AT: 20,
  BE: 16,
  BA: 20,
  BG: 22,
  HR: 21,
  CY: 28,
  CZ: 24,
  DK: 18,
  EE: 20,
  FO: 18,
  FI: 18,
  FR: 27,
  DE: 22,
  GI: 23,
  GR: 27,
  GL: 18,
  HU: 28,
  IS: 26,
  IE: 22,
  IL: 23,
  IT: 27,
  LV: 21,
  LI: 21,
  LT: 20,
  LU: 20,
  MK: 19,
  MT: 31,
  MC: 27,
  ME: 22,
  NL: 18,
  NO: 15,
  PL: 28,
  PT: 25,
  RO: 24,
  SM: 27,
  RS: 22,
  SK: 24,
  SI: 19,
  ES: 24,
  SE: 24,
  CH: 21,
  TR: 26,
  GB: 22,
};

export function compactIban(input: string): string {
  return input.replace(/\s+/g, "").toUpperCase();
}

export function ibanMod97(compact: string): number {
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let expanded = "";
  for (const char of rearranged) {
    const code = char.charCodeAt(0);
    if (code >= 65 && code <= 90) {
      expanded += String(code - 55);
    } else {
      expanded += char;
    }
  }
  let remainder = 0;
  for (const digit of expanded) {
    remainder = (remainder * 10 + (digit.charCodeAt(0) - 48)) % 97;
  }
  return remainder;
}

export function ibanValid(input: string): boolean {
  const compact = compactIban(input);
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(compact)) {
    return false;
  }
  if (compact.length < 15 || compact.length > 34) {
    return false;
  }
  const country = compact.slice(0, 2);
  const expected = IBAN_LENGTHS[country];
  if (expected !== undefined && compact.length !== expected) {
    return false;
  }
  return ibanMod97(compact) === 1;
}
