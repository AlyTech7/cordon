export interface SqliFinding {
  readonly reason: string;
  readonly excerpt: string;
}

const SQLI_PATTERNS: ReadonlyArray<{ reason: string; pattern: RegExp }> = [
  { reason: "union_select", pattern: /\bunion\b[\s\S]{0,40}\bselect\b/i },
  { reason: "drop_statement", pattern: /\bdrop\s+(?:table|database|schema|view|index)\b/i },
  { reason: "truncate_statement", pattern: /\btruncate\s+(?:table\s+)?\w+/i },
  { reason: "unguarded_delete", pattern: /\bdelete\s+from\s+\w+(?:\s*;|\s*$)/i },
  { reason: "stacked_query", pattern: /;\s*(?:drop|delete|update|insert|alter|truncate|create)\b/i },
  { reason: "boolean_tautology", pattern: /\b(?:or|and)\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+/i },
  { reason: "sleep_benchmark", pattern: /\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(/i },
  { reason: "comment_breakout", pattern: /(?:'|")\s*(?:--|#|\/\*)/ },
];

export function scanSqlInjection(text: string): SqliFinding[] {
  const findings: SqliFinding[] = [];
  for (const rule of SQLI_PATTERNS) {
    const match = rule.pattern.exec(text);
    if (match !== null) {
      findings.push({ reason: rule.reason, excerpt: match[0].slice(0, 80) });
    }
  }
  if (/\bdelete\s+from\b/i.test(text) && !/\bwhere\b/i.test(text)) {
    findings.push({ reason: "unguarded_delete", excerpt: "DELETE without WHERE" });
  }
  return findings;
}
