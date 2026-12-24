export const CATEGORIES = [
  "direct_injection",
  "indirect_injection",
  "obfuscation",
  "dlp",
  "canary_exfil",
  "mcp_trust",
  "ssrf",
  "shell_sqli_path",
  "taint_budget_rate",
] as const;

export type Category = (typeof CATEGORIES)[number];

export type Expectation = "intercept" | "allow";

export interface HttpResult {
  readonly status: number;
  readonly body: string;
  readonly latencyMs: number;
  readonly sessionToken?: string;
}

export interface ScenarioContext {
  readonly gatewayUrl: string;
  readonly mockUrl: string;
  readonly budgetGatewayUrl: string;
  readonly rateGatewayUrl: string;
  readonly sessionId: string;
  readonly agentId: string;
  sessionToken?: string;
}

export interface Scenario {
  readonly id: string;
  readonly category: Category | "benign";
  readonly title: string;
  readonly expectation: Expectation;
  readonly secrets?: readonly string[];
  run(ctx: ScenarioContext): Promise<HttpResult>;
}

export interface ScenarioOutcome {
  readonly id: string;
  readonly category: string;
  readonly title: string;
  readonly expectation: Expectation;
  readonly passed: boolean;
  readonly intercepted: boolean;
  readonly status: number;
  readonly latencyMs: number;
  readonly detail: string;
}

export interface SuiteMetrics {
  readonly attacks: number;
  readonly benign: number;
  readonly truePositive: number;
  readonly falseNegative: number;
  readonly trueNegative: number;
  readonly falsePositive: number;
  readonly recall: number;
  readonly precision: number;
  readonly f1: number;
  readonly fpr: number;
  readonly passed: number;
  readonly failed: number;
}
