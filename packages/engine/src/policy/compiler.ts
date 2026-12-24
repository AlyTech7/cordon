import { parse as parseYaml } from "yaml";

import { canonicalJson, sha256Hex } from "../crypto/canonical.js";
import { PolicyBundleSchema, type PolicyBundle } from "./schema.js";

export class PolicyCompileError extends Error {
  readonly issues: readonly string[];

  constructor(message: string, issues: readonly string[]) {
    super(message);
    this.name = "PolicyCompileError";
    this.issues = issues;
  }
}

export interface CompiledPolicy {
  readonly bundle: PolicyBundle;
  readonly canonical: string;
  readonly digest: string;
}

export function compilePolicyYaml(source: string): CompiledPolicy {
  let parsed: unknown;
  try {
    parsed = parseYaml(source);
  } catch (error) {
    const message = error instanceof Error ? error.message : "invalid YAML";
    throw new PolicyCompileError("Policy YAML could not be parsed", [message]);
  }
  return compilePolicyDocument(parsed);
}

export function compilePolicyDocument(document: unknown): CompiledPolicy {
  const result = PolicyBundleSchema.safeParse(document);
  if (!result.success) {
    throw new PolicyCompileError(
      "Policy failed strict schema validation",
      result.error.issues.map((issue) => `${issue.path.join(".")}: ${issue.message}`),
    );
  }
  if (result.data.spec.injection.alertThreshold > result.data.spec.injection.blockThreshold) {
    throw new PolicyCompileError("Policy injection thresholds are inconsistent", [
      "alertThreshold must be <= blockThreshold",
    ]);
  }
  const canonical = canonicalJson(result.data);
  return {
    bundle: result.data,
    canonical,
    digest: sha256Hex(canonical),
  };
}
