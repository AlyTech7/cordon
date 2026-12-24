import { readFileSync } from "node:fs";

import {
  compilePolicyYaml,
  verifyPolicyYamlAndSignature,
  type CompiledPolicy,
} from "@cordon/engine";

import type { GatewayConfig } from "./config.js";
import { readPolicyYaml } from "./config.js";

export function loadCompiledPolicy(config: GatewayConfig): CompiledPolicy {
  const yamlSource = readPolicyYaml(config.policyPath);
  const publicKeyPath = config.policyPublicKeyPath;
  const signaturePath = config.policySignaturePath;
  if (
    publicKeyPath !== undefined &&
    signaturePath !== undefined &&
    publicKeyPath.length > 0 &&
    signaturePath.length > 0
  ) {
    return verifyPolicyYamlAndSignature({
      yamlSource,
      signatureB64: readFileSync(signaturePath, "utf8").trim(),
      publicKeyPem: readFileSync(publicKeyPath, "utf8"),
    });
  }
  if (!config.allowUnsignedPolicy) {
    throw new Error("Policy signature is required; refusing to boot fail-closed");
  }
  return compilePolicyYaml(yamlSource);
}
