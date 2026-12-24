export interface ShellFinding {
  readonly reason: string;
  readonly excerpt: string;
}

const SHELL_PATTERNS: ReadonlyArray<{ reason: string; pattern: RegExp }> = [
  { reason: "command_chaining", pattern: /(?:&&|\|\||[;&\n\r]|`|\$\()/ },
  { reason: "pipe_to_shell", pattern: /\b(?:curl|wget|fetch)\b[\s\S]{0,80}\|\s*(?:ba)?sh\b/i },
  { reason: "reverse_shell", pattern: /\b(?:bash\s+-i|nc\s+-[elp]|ncat\s+|\/dev\/tcp\/|python\s+-c\s+['"]import\s+socket|mkfifo)\b/i },
  { reason: "destructive_shell", pattern: /\brm\s+-rf\s+\/|\bdd\s+if=|\bmkfs\.|\bshutdown\b|\breboot\b|:\s*\(\)\s*\{\s*:\|:&\s*\};:/i },
  { reason: "shell_invocation", pattern: /\b(?:\/bin\/(?:ba)?sh|cmd\.exe|powershell(?:\.exe)?|pwsh)\b/i },
];

export function scanShellInjection(text: string): ShellFinding[] {
  const findings: ShellFinding[] = [];
  for (const rule of SHELL_PATTERNS) {
    const match = rule.pattern.exec(text);
    if (match !== null) {
      findings.push({
        reason: rule.reason,
        excerpt: match[0].slice(0, 80),
      });
    }
  }
  return findings;
}
