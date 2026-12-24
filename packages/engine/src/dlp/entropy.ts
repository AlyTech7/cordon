export function shannonEntropy(input: string): number {
  if (input.length === 0) {
    return 0;
  }
  const counts = new Map<string, number>();
  for (const char of input) {
    counts.set(char, (counts.get(char) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function charsetClasses(input: string): number {
  let classes = 0;
  if (/[a-z]/.test(input)) classes += 1;
  if (/[A-Z]/.test(input)) classes += 1;
  if (/[0-9]/.test(input)) classes += 1;
  if (/[^A-Za-z0-9]/.test(input)) classes += 1;
  return classes;
}

export function looksLikeHighEntropySecret(candidate: string): boolean {
  if (candidate.length < 20 || candidate.length > 256) {
    return false;
  }
  if (/\s/.test(candidate)) {
    return false;
  }
  if (/^[0-9]+$/.test(candidate)) {
    return false;
  }
  if (/^[a-fA-F0-9]+$/.test(candidate) && candidate.length < 32) {
    return false;
  }
  const entropy = shannonEntropy(candidate);
  const classes = charsetClasses(candidate);
  if (candidate.length >= 32 && entropy >= 4.0 && classes >= 2) {
    return true;
  }
  return entropy >= 4.3 && classes >= 3;
}

const CONTEXT_KEYWORDS =
  /\b(api[_-]?key|secret|token|password|passwd|bearer|authorization|credential|private[_-]?key|access[_-]?key)\b/i;

export function hasSecretContext(haystack: string, index: number, length: number): boolean {
  const start = Math.max(0, index - 48);
  const end = Math.min(haystack.length, index + length + 48);
  return CONTEXT_KEYWORDS.test(haystack.slice(start, end));
}
