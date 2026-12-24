export type InspectionChannel =
  | "llm_ingress"
  | "llm_egress"
  | "mcp_tool_description"
  | "mcp_tool_result"
  | "tool_arguments";

export interface InjectionHit {
  readonly ruleId: string;
  readonly weight: number;
  readonly excerpt: string;
  readonly owaspLlm: readonly string[];
  readonly owaspAgentic: readonly string[];
  readonly mitreAtlas: readonly string[];
}

export interface InjectionScore {
  readonly score: number;
  readonly hits: readonly InjectionHit[];
  readonly owaspLlm: readonly string[];
  readonly owaspAgentic: readonly string[];
  readonly mitreAtlas: readonly string[];
}

export interface SemanticClassifier {
  classify(input: {
    readonly text: string;
    readonly heuristicScore: number;
    readonly channel: InspectionChannel;
  }): Promise<{ readonly score: number; readonly labels: readonly string[] } | undefined>;
}
