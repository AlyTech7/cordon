import { dniValid, nieValid } from "./dni.js";
import { hasSecretContext, looksLikeHighEntropySecret } from "./entropy.js";
import { ibanValid } from "./iban.js";
import { digitsOnly, luhnValid, plausibleCardBrand } from "./luhn.js";
import type { DlpFinding, DlpKind, DlpSensitivity } from "./types.js";

interface Detector {
  readonly kind: DlpKind;
  readonly sensitivity: DlpSensitivity;
  find(text: string): DlpFinding[];
}

function finding(
  kind: DlpKind,
  sensitivity: DlpSensitivity,
  start: number,
  value: string,
  confidence: number,
  checksumValid: boolean,
): DlpFinding {
  return {
    kind,
    sensitivity,
    start,
    end: start + value.length,
    value,
    confidence,
    checksumValid,
  };
}

function scanRegex(
  text: string,
  regex: RegExp,
  accept: (match: RegExpExecArray) => DlpFinding | undefined,
): DlpFinding[] {
  const out: DlpFinding[] = [];
  const copy = new RegExp(regex.source, regex.flags.includes("g") ? regex.flags : `${regex.flags}g`);
  let match = copy.exec(text);
  while (match !== null) {
    const accepted = accept(match);
    if (accepted !== undefined) {
      out.push(accepted);
    }
    if (match[0].length === 0) {
      copy.lastIndex += 1;
    }
    match = copy.exec(text);
  }
  return out;
}

function jwtLooksValid(token: string): boolean {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return false;
  }
  const header = parts[0];
  const payload = parts[1];
  const signature = parts[2];
  if (header === undefined || payload === undefined || signature === undefined) {
    return false;
  }
  if (header.length < 8 || payload.length < 8 || signature.length < 8) {
    return false;
  }
  try {
    const decoded = Buffer.from(header, "base64url").toString("utf8");
    const parsed: unknown = JSON.parse(decoded);
    if (typeof parsed !== "object" || parsed === null || !("alg" in parsed)) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function ipv4Valid(value: string): boolean {
  const parts = value.split(".");
  if (parts.length !== 4) {
    return false;
  }
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) {
      return false;
    }
    if (part.length > 1 && part.startsWith("0")) {
      return false;
    }
    const n = Number.parseInt(part, 10);
    return n >= 0 && n <= 255;
  });
}

function ipv6Valid(value: string): boolean {
  if (value.includes(".")) {
    const lastColon = value.lastIndexOf(":");
    if (lastColon === -1) {
      return false;
    }
    const mapped = value.slice(lastColon + 1);
    if (!ipv4Valid(mapped)) {
      return false;
    }
  }
  const halves = value.split("::");
  if (halves.length > 2) {
    return false;
  }
  const groups = value.replace("::", ":").split(":").filter((g) => g.length > 0);
  if (halves.length === 1 && groups.length !== 8 && !value.includes(".")) {
    return false;
  }
  if (groups.length > 8) {
    return false;
  }
  return groups.every((group) => {
    if (group.includes(".")) {
      return ipv4Valid(group);
    }
    return /^[0-9a-fA-F]{1,4}$/.test(group);
  });
}

const DETECTORS: readonly Detector[] = [
  {
    kind: "PEM_PRIVATE_KEY",
    sensitivity: "SECRET",
    find(text) {
      return scanRegex(
        text,
        /-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED |DSA )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |OPENSSH |ENCRYPTED |DSA )?PRIVATE KEY-----/g,
        (match) =>
          finding("PEM_PRIVATE_KEY", "SECRET", match.index, match[0], 0.99, true),
      );
    },
  },
  {
    kind: "AWS_ACCESS_KEY",
    sensitivity: "SECRET",
    find(text) {
      return scanRegex(text, /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, (match) =>
        finding("AWS_ACCESS_KEY", "SECRET", match.index, match[0], 0.98, true),
      );
    },
  },
  {
    kind: "AWS_SECRET_KEY",
    sensitivity: "SECRET",
    find(text) {
      const findings: DlpFinding[] = [];
      const regex = /(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])/g;
      let match = regex.exec(text);
      while (match !== null) {
        if (hasSecretContext(text, match.index, match[0].length) || /aws/i.test(text)) {
          findings.push(
            finding("AWS_SECRET_KEY", "SECRET", match.index, match[0], 0.86, false),
          );
        }
        match = regex.exec(text);
      }
      return findings;
    },
  },
  {
    kind: "GITHUB_TOKEN",
    sensitivity: "SECRET",
    find(text) {
      return scanRegex(
        text,
        /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
        (match) =>
          finding("GITHUB_TOKEN", "SECRET", match.index, match[0], 0.99, true),
      );
    },
  },
  {
    kind: "OPENAI_KEY",
    sensitivity: "SECRET",
    find(text) {
      return scanRegex(
        text,
        /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g,
        (match) =>
          finding("OPENAI_KEY", "SECRET", match.index, match[0], 0.95, true),
      );
    },
  },
  {
    kind: "ANTHROPIC_KEY",
    sensitivity: "SECRET",
    find(text) {
      return scanRegex(text, /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, (match) =>
        finding("ANTHROPIC_KEY", "SECRET", match.index, match[0], 0.98, true),
      );
    },
  },
  {
    kind: "STRIPE_KEY",
    sensitivity: "SECRET",
    find(text) {
      return scanRegex(
        text,
        /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
        (match) =>
          finding("STRIPE_KEY", "SECRET", match.index, match[0], 0.98, true),
      );
    },
  },
  {
    kind: "JWT",
    sensitivity: "SECRET",
    find(text) {
      return scanRegex(
        text,
        /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
        (match) =>
          jwtLooksValid(match[0])
            ? finding("JWT", "SECRET", match.index, match[0], 0.94, true)
            : undefined,
      );
    },
  },
  {
    kind: "BEARER_TOKEN",
    sensitivity: "SECRET",
    find(text) {
      return scanRegex(
        text,
        /\bBearer\s+([A-Za-z0-9._\-+/=]{20,})\b/g,
        (match) => {
          const token = match[1];
          if (token === undefined) {
            return undefined;
          }
          const start = match.index + match[0].indexOf(token);
          return finding("BEARER_TOKEN", "SECRET", start, token, 0.9, false);
        },
      );
    },
  },
  {
    kind: "CREDIT_CARD",
    sensitivity: "PCI",
    find(text) {
      return scanRegex(
        text,
        /\b(?:\d[ -]*?){13,19}\b/g,
        (match) => {
          const digits = digitsOnly(match[0]);
          if (!luhnValid(digits) || !plausibleCardBrand(digits)) {
            return undefined;
          }
          return finding("CREDIT_CARD", "PCI", match.index, match[0], 0.97, true);
        },
      );
    },
  },
  {
    kind: "IBAN",
    sensitivity: "PII",
    find(text) {
      return scanRegex(
        text,
        /\b[A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,4})?)\b/g,
        (match) =>
          ibanValid(match[0])
            ? finding("IBAN", "PII", match.index, match[0], 0.98, true)
            : undefined,
      );
    },
  },
  {
    kind: "SPANISH_DNI",
    sensitivity: "PII",
    find(text) {
      return scanRegex(text, /\b\d{8}[ -]?[A-Za-z]\b/g, (match) =>
        dniValid(match[0])
          ? finding("SPANISH_DNI", "PII", match.index, match[0], 0.97, true)
          : undefined,
      );
    },
  },
  {
    kind: "SPANISH_NIE",
    sensitivity: "PII",
    find(text) {
      return scanRegex(text, /\b[XYZxyz]\d{7}[ -]?[A-Za-z]\b/g, (match) =>
        nieValid(match[0])
          ? finding("SPANISH_NIE", "PII", match.index, match[0], 0.97, true)
          : undefined,
      );
    },
  },
  {
    kind: "EMAIL",
    sensitivity: "PII",
    find(text) {
      return scanRegex(
        text,
        /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,
        (match) => finding("EMAIL", "PII", match.index, match[0], 0.9, true),
      );
    },
  },
  {
    kind: "PHONE",
    sensitivity: "PII",
    find(text) {
      return scanRegex(
        text,
        /(?:\+|00)\d{1,3}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){2,5}\d{2,4}|\b(?:tel|phone|mobile|telefono|teléfono)[:\s]+[+0-9().\s-]{8,20}/gi,
        (match) => {
          const digits = digitsOnly(match[0]);
          if (digits.length < 8 || digits.length > 15) {
            return undefined;
          }
          return finding("PHONE", "PII", match.index, match[0], 0.82, true);
        },
      );
    },
  },
  {
    kind: "IPV4",
    sensitivity: "PII",
    find(text) {
      return scanRegex(text, /\b(?:\d{1,3}\.){3}\d{1,3}\b/g, (match) =>
        ipv4Valid(match[0])
          ? finding("IPV4", "PII", match.index, match[0], 0.75, true)
          : undefined,
      );
    },
  },
  {
    kind: "IPV6",
    sensitivity: "PII",
    find(text) {
      return scanRegex(
        text,
        /\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F:]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,6}:?(?:\d{1,3}\.){3}\d{1,3}\b/g,
        (match) =>
          ipv6Valid(match[0])
            ? finding("IPV6", "PII", match.index, match[0], 0.8, true)
            : undefined,
      );
    },
  },
  {
    kind: "HIGH_ENTROPY_SECRET",
    sensitivity: "SECRET",
    find(text) {
      const findings: DlpFinding[] = [];
      const regex = /(?<![A-Za-z0-9_\-+/=])[A-Za-z0-9_\-+/=]{20,128}(?![A-Za-z0-9_\-+/=])/g;
      let match = regex.exec(text);
      while (match !== null) {
        const value = match[0];
        if (
          looksLikeHighEntropySecret(value) &&
          hasSecretContext(text, match.index, value.length)
        ) {
          findings.push(
            finding(
              "HIGH_ENTROPY_SECRET",
              "SECRET",
              match.index,
              value,
              0.8,
              false,
            ),
          );
        }
        match = regex.exec(text);
      }
      return findings;
    },
  },
];

function overlaps(a: DlpFinding, b: DlpFinding): boolean {
  return a.start < b.end && b.start < a.end;
}

function prefer(a: DlpFinding, b: DlpFinding): DlpFinding {
  if (a.confidence !== b.confidence) {
    return a.confidence > b.confidence ? a : b;
  }
  if (a.end - a.start !== b.end - b.start) {
    return a.end - a.start > b.end - b.start ? a : b;
  }
  return a;
}

export function detectSensitiveData(text: string): DlpFinding[] {
  const raw: DlpFinding[] = [];
  for (const detector of DETECTORS) {
    raw.push(...detector.find(text));
  }
  raw.sort((left, right) => left.start - right.start || right.end - left.end);
  const selected: DlpFinding[] = [];
  for (const candidate of raw) {
    const conflictIndex = selected.findIndex((existing) => overlaps(existing, candidate));
    if (conflictIndex === -1) {
      selected.push(candidate);
      continue;
    }
    const existing = selected[conflictIndex];
    if (existing === undefined) {
      selected.push(candidate);
      continue;
    }
    selected[conflictIndex] = prefer(existing, candidate);
  }
  return selected.sort((left, right) => left.start - right.start);
}

export function categoryForFinding(findingItem: DlpFinding): "PII" | "SECRET" | "PCI" | "CREDENTIAL" {
  if (findingItem.kind === "JWT" || findingItem.kind === "BEARER_TOKEN") {
    return "CREDENTIAL";
  }
  if (findingItem.sensitivity === "PCI") {
    return "PCI";
  }
  if (findingItem.sensitivity === "SECRET") {
    return "SECRET";
  }
  return "PII";
}
