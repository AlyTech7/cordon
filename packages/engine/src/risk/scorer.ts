export interface RiskInputs {
  readonly injectionScore: number;
  readonly dlpSecretCount: number;
  readonly dlpPiiCount: number;
  readonly toolBlocked: boolean;
  readonly taintEscalated: boolean;
  readonly canaryHit: boolean;
  readonly mcpCritical: boolean;
}

export interface RiskScore {
  readonly score: number;
  readonly severity: "low" | "medium" | "high" | "critical";
}

export function scoreRisk(inputs: RiskInputs): RiskScore {
  let score = inputs.injectionScore;
  score += Math.min(30, inputs.dlpSecretCount * 18);
  score += Math.min(20, inputs.dlpPiiCount * 8);
  if (inputs.toolBlocked) score += 35;
  if (inputs.taintEscalated) score += 30;
  if (inputs.canaryHit) score = 100;
  if (inputs.mcpCritical) score = 100;
  score = Math.max(0, Math.min(100, score));
  const severity =
    score >= 90 ? "critical" : score >= 70 ? "high" : score >= 40 ? "medium" : "low";
  return { score, severity };
}
