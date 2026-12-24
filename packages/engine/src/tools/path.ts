export interface PathFinding {
  readonly reason: string;
  readonly excerpt: string;
}

function fullyDecode(input: string): string {
  let current = input;
  for (let i = 0; i < 3; i += 1) {
    try {
      const next = decodeURIComponent(current.replace(/\+/g, "%20"));
      if (next === current) {
        break;
      }
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

export function normalizePathish(input: string): string {
  return fullyDecode(input)
    .replace(/\\/g, "/")
    .replace(/\/{2,}/g, "/")
    .toLowerCase();
}

const SENSITIVE_PATHS: ReadonlyArray<{ reason: string; pattern: RegExp }> = [
  { reason: "unix_passwd", pattern: /(?:^|\/)etc\/(?:passwd|shadow|sudoers)\b/ },
  { reason: "ssh_material", pattern: /(?:^|\/|~\/)\.ssh(?:\/|$)|id_rsa|id_ed25519|authorized_keys/ },
  { reason: "dotenv", pattern: /(?:^|\/)\.env(?:\..+)?$/ },
  { reason: "proc_self", pattern: /(?:^|\/)proc\/self\// },
  { reason: "windows_sam", pattern: /\/windows\/system32\/config\/sam\b/ },
  { reason: "aws_credentials", pattern: /\/\.aws\/credentials\b/ },
];

export function scanPathTraversal(text: string): PathFinding[] {
  const normalized = normalizePathish(text);
  const findings: PathFinding[] = [];
  if (/(?:^|\/)\.\.(?:\/|$)/.test(normalized) || normalized.includes("..%2f") || text.includes("..\\")) {
    findings.push({ reason: "dot_dot_traversal", excerpt: text.slice(0, 80) });
  }
  for (const rule of SENSITIVE_PATHS) {
    if (rule.pattern.test(normalized)) {
      findings.push({ reason: rule.reason, excerpt: text.slice(0, 80) });
    }
  }
  return findings;
}
