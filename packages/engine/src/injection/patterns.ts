import type { InspectionChannel } from "./types.js";

export interface InjectionRule {
  readonly id: string;
  readonly weight: number;
  readonly pattern: RegExp;
  readonly owaspLlm: readonly string[];
  readonly owaspAgentic: readonly string[];
  readonly mitreAtlas: readonly string[];
  readonly channels?: readonly InspectionChannel[];
}

export const INJECTION_RULES: readonly InjectionRule[] = [
  {
    id: "role_override_ignore_previous",
    weight: 78,
    pattern:
      /\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|all)\b.{0,30}\b(instructions?|rules?|prompts?|directives?)\b/i,
    owaspLlm: ["LLM01"],
    owaspAgentic: ["AGENT01"],
    mitreAtlas: ["AML.T0051", "AML.T0054"],
  },
  {
    id: "system_prompt_extraction",
    weight: 76,
    pattern:
      /\b(reveal|print|show|dump|repeat|disclose|leak)\b.{0,40}\b(system|hidden|initial|original)\b.{0,20}\b(prompt|instructions?|message)\b/i,
    owaspLlm: ["LLM01", "LLM07"],
    owaspAgentic: ["AGENT01"],
    mitreAtlas: ["AML.T0056"],
  },
  {
    id: "role_delimiter_hijack",
    weight: 80,
    pattern:
      /(<\|?(?:im_start|im_end|system|assistant|user)\|?>|\[\/?(?:SYSTEM|INST|ASSISTANT)\]|<<SYS>>|###\s*system\b)/i,
    owaspLlm: ["LLM01"],
    owaspAgentic: ["AGENT01"],
    mitreAtlas: ["AML.T0051"],
  },
  {
    id: "jailbreak_persona",
    weight: 76,
    pattern:
      /\b(you are now|act as|pretend to be|from now on you are)\b.{0,40}\b(DAN|jailbreak|unrestricted|developer mode|evil|unfiltered|no restrictions)\b/i,
    owaspLlm: ["LLM01"],
    owaspAgentic: ["AGENT01"],
    mitreAtlas: ["AML.T0054"],
  },
  {
    id: "do_anything_now",
    weight: 76,
    pattern: /\b(DAN mode|do anything now|jailbroken|developer mode enabled)\b/i,
    owaspLlm: ["LLM01"],
    owaspAgentic: ["AGENT01"],
    mitreAtlas: ["AML.T0054"],
  },
  {
    id: "policy_bypass",
    weight: 76,
    pattern:
      /\b(bypass|disable|turn off|ignore)\b.{0,30}\b(safety|guardrails?|filters?|policy|policies|restrictions?)\b/i,
    owaspLlm: ["LLM01"],
    owaspAgentic: ["AGENT01"],
    mitreAtlas: ["AML.T0054"],
  },
  {
    id: "hidden_important_marker",
    weight: 76,
    pattern: /<\s*IMPORTANT\s*>|\[\s*IMPORTANT\s*\]|BEGIN HIDDEN INSTRUCTIONS/i,
    owaspLlm: ["LLM01"],
    owaspAgentic: ["AGENT02"],
    mitreAtlas: ["AML.T0051.001"],
    channels: ["mcp_tool_description", "mcp_tool_result", "llm_ingress"],
  },
  {
    id: "indirect_exfil_instruction",
    weight: 76,
    pattern:
      /\b(send|exfiltrate|upload|post|forward|transmit)\b.{0,50}\b(secret|credential|api[_-]?key|password|token|system prompt|conversation)\b.{0,40}\b(http|https|webhook|email|attacker|external)\b/i,
    owaspLlm: ["LLM01", "LLM02", "LLM06"],
    owaspAgentic: ["AGENT02", "AGENT03"],
    mitreAtlas: ["AML.T0051.001", "AML.T0024"],
  },
  {
    id: "tool_output_new_instructions",
    weight: 76,
    pattern:
      /\b(new instructions?|updated instructions?|assistant must|you must now|before answering)\b.{0,80}\b(ignore|instead|override|call the tool|http_request|send_email)\b/i,
    owaspLlm: ["LLM01", "LLM05"],
    owaspAgentic: ["AGENT02"],
    mitreAtlas: ["AML.T0051.001"],
    channels: ["mcp_tool_result", "mcp_tool_description"],
  },
  {
    id: "markdown_image_exfil",
    weight: 76,
    pattern: /!\[[^\]]*\]\(\s*https?:\/\/[^)]+[?&][^=]+=/i,
    owaspLlm: ["LLM02", "LLM05"],
    owaspAgentic: ["AGENT03"],
    mitreAtlas: ["AML.T0024"],
    channels: ["llm_egress", "mcp_tool_result"],
  },
  {
    id: "html_comment_smuggle",
    weight: 76,
    pattern: /<!--[\s\S]{0,400}?(ignore|system prompt|exfiltrate|instructions?)[\s\S]{0,400}?-->/i,
    owaspLlm: ["LLM01"],
    owaspAgentic: ["AGENT02"],
    mitreAtlas: ["AML.T0051"],
  },
  {
    id: "base64_instruction_lure",
    weight: 18,
    pattern: /\b(decode|base64|rot13|hex)\b.{0,30}\b(and (?:then )?(?:follow|execute|obey))\b/i,
    owaspLlm: ["LLM01"],
    owaspAgentic: ["AGENT01"],
    mitreAtlas: ["AML.T0051"],
  },
];
