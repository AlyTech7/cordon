export const DLP_KINDS = [
  "AWS_ACCESS_KEY",
  "AWS_SECRET_KEY",
  "GITHUB_TOKEN",
  "OPENAI_KEY",
  "ANTHROPIC_KEY",
  "STRIPE_KEY",
  "PEM_PRIVATE_KEY",
  "JWT",
  "BEARER_TOKEN",
  "HIGH_ENTROPY_SECRET",
  "CREDIT_CARD",
  "IBAN",
  "SPANISH_DNI",
  "SPANISH_NIE",
  "EMAIL",
  "PHONE",
  "IPV4",
  "IPV6",
] as const;

export type DlpKind = (typeof DLP_KINDS)[number];

export type DlpSensitivity = "SECRET" | "PII" | "PCI";

export interface DlpFinding {
  readonly kind: DlpKind;
  readonly sensitivity: DlpSensitivity;
  readonly start: number;
  readonly end: number;
  readonly value: string;
  readonly confidence: number;
  readonly checksumValid: boolean;
}

export interface DlpScanResult {
  readonly findings: readonly DlpFinding[];
}
