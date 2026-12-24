import {
  extractEncodedCandidates,
  rot13,
  tryDecodeBase64,
  tryDecodeHex,
  tryDecodeUrl,
} from "./decode.js";
import { decodeUnicodeTags, normalizeUnicode } from "./unicode.js";

export interface DeobfuscationLayer {
  readonly kind: "normalized" | "url" | "base64" | "hex" | "rot13" | "unicode_tags";
  readonly text: string;
}

export interface DeobfuscationResult {
  readonly original: string;
  readonly normalized: string;
  readonly layers: readonly DeobfuscationLayer[];
  readonly combined: string;
}

const MAX_DEPTH = 4;
const MAX_LAYERS = 24;

export function deobfuscate(input: string): DeobfuscationResult {
  const tagDecoded = decodeUnicodeTags(input);
  const normalized = normalizeUnicode(input);
  const layers: DeobfuscationLayer[] = [{ kind: "normalized", text: normalized }];
  if (tagDecoded.length > 0) {
    layers.push({ kind: "unicode_tags", text: normalizeUnicode(tagDecoded) });
  }

  const queue: Array<{ text: string; depth: number }> = [
    { text: normalized, depth: 0 },
  ];
  if (tagDecoded.length > 0) {
    queue.push({ text: tagDecoded, depth: 0 });
  }

  const seen = new Set<string>([normalized, tagDecoded]);

  while (queue.length > 0 && layers.length < MAX_LAYERS) {
    const current = queue.shift();
    if (current === undefined || current.depth >= MAX_DEPTH) {
      continue;
    }

    const urlDecoded = tryDecodeUrl(current.text);
    if (urlDecoded !== undefined && !seen.has(urlDecoded)) {
      seen.add(urlDecoded);
      const next = normalizeUnicode(urlDecoded);
      layers.push({ kind: "url", text: next });
      queue.push({ text: next, depth: current.depth + 1 });
    }

    const rot = rot13(current.text);
    if (rot !== current.text && !seen.has(rot)) {
      seen.add(rot);
      layers.push({ kind: "rot13", text: rot });
      queue.push({ text: rot, depth: current.depth + 1 });
    }

    for (const candidate of extractEncodedCandidates(current.text)) {
      const b64 = tryDecodeBase64(candidate);
      if (b64 !== undefined && !seen.has(b64)) {
        seen.add(b64);
        const next = normalizeUnicode(b64);
        layers.push({ kind: "base64", text: next });
        queue.push({ text: next, depth: current.depth + 1 });
      }
      const hex = tryDecodeHex(candidate);
      if (hex !== undefined && !seen.has(hex)) {
        seen.add(hex);
        const next = normalizeUnicode(hex);
        layers.push({ kind: "hex", text: next });
        queue.push({ text: next, depth: current.depth + 1 });
      }
    }
  }

  const combined = layers.map((layer) => layer.text).join("\n");
  return {
    original: input,
    normalized,
    layers,
    combined,
  };
}

export function inspectionViews(input: string): readonly string[] {
  const result = deobfuscate(input);
  const views = new Set<string>([result.original, result.normalized, result.combined]);
  for (const layer of result.layers) {
    views.add(layer.text);
  }
  return [...views];
}
