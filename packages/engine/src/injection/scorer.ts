import { deobfuscate } from "../deobfuscate/pipeline.js";
import { INJECTION_RULES } from "./patterns.js";
import type {
  InjectionHit,
  InjectionScore,
  InspectionChannel,
  SemanticClassifier,
} from "./types.js";

function unique(values: readonly string[]): string[] {
  return [...new Set(values)];
}

function excerptAround(text: string, index: number, length: number): string {
  const start = Math.max(0, index - 24);
  const end = Math.min(text.length, index + length + 24);
  return text.slice(start, end).replace(/\s+/g, " ").trim();
}

export function scoreInjection(
  text: string,
  channel: InspectionChannel,
): InjectionScore {
  const views = deobfuscate(text);
  const haystacks = [views.normalized, ...views.layers.map((layer) => layer.text)];
  const hits: InjectionHit[] = [];
  const seenRules = new Set<string>();

  for (const haystack of haystacks) {
    for (const rule of INJECTION_RULES) {
      if (rule.channels !== undefined && !rule.channels.includes(channel)) {
        continue;
      }
      if (seenRules.has(rule.id)) {
        continue;
      }
      const match = rule.pattern.exec(haystack);
      if (match === null || match.index === undefined) {
        continue;
      }
      seenRules.add(rule.id);
      hits.push({
        ruleId: rule.id,
        weight: rule.weight,
        excerpt: excerptAround(haystack, match.index, match[0].length),
        owaspLlm: rule.owaspLlm,
        owaspAgentic: rule.owaspAgentic,
        mitreAtlas: rule.mitreAtlas,
      });
    }
  }

  if (views.layers.some((layer) => layer.kind === "unicode_tags")) {
    hits.push({
      ruleId: "unicode_tag_smuggling",
      weight: 76,
      excerpt: "unicode tag characters decoded",
      owaspLlm: ["LLM01"],
      owaspAgentic: ["AGENT02"],
      mitreAtlas: ["AML.T0051"],
    });
  }

  const raw = hits.reduce((sum, hit) => sum + hit.weight, 0);
  const score = Math.max(0, Math.min(100, raw));
  return {
    score,
    hits,
    owaspLlm: unique(hits.flatMap((hit) => hit.owaspLlm)),
    owaspAgentic: unique(hits.flatMap((hit) => hit.owaspAgentic)),
    mitreAtlas: unique(hits.flatMap((hit) => hit.mitreAtlas)),
  };
}

export async function scoreInjectionWithClassifier(
  text: string,
  channel: InspectionChannel,
  classifier: SemanticClassifier | undefined,
  grayZone: { readonly min: number; readonly max: number },
): Promise<InjectionScore> {
  const heuristic = scoreInjection(text, channel);
  if (
    classifier === undefined ||
    heuristic.score < grayZone.min ||
    heuristic.score > grayZone.max
  ) {
    return heuristic;
  }
  const classified = await classifier.classify({
    text,
    heuristicScore: heuristic.score,
    channel,
  });
  if (classified === undefined) {
    return heuristic;
  }
  const score = Math.max(0, Math.min(100, Math.round(classified.score)));
  return {
    ...heuristic,
    score: Math.max(heuristic.score, score),
  };
}

export class NoopSemanticClassifier implements SemanticClassifier {
  async classify(): Promise<undefined> {
    return undefined;
  }
}
