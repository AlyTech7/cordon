import { sha256Hex } from "../crypto/canonical.js";
import { signEd25519, verifyEd25519 } from "../crypto/ed25519.js";
import { compilePolicyDocument, compilePolicyYaml, type CompiledPolicy } from "./compiler.js";
import {
  SignedPolicyEnvelopeSchema,
  type SignedPolicyEnvelope,
} from "./schema.js";

export class PolicySignatureError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PolicySignatureError";
  }
}

export function fingerprintPublicKey(publicKeyPem: string): string {
  return sha256Hex(publicKeyPem.replace(/\r\n/g, "\n").trim());
}

export function signCompiledPolicy(
  compiled: CompiledPolicy,
  privateKeyPem: string,
  publicKeyPem: string,
  signedAt: string = new Date().toISOString(),
): SignedPolicyEnvelope {
  const value = signEd25519(compiled.canonical, privateKeyPem);
  return {
    bundle: compiled.bundle,
    signature: {
      alg: "Ed25519",
      publicKeyFingerprint: fingerprintPublicKey(publicKeyPem),
      value,
      signedAt,
    },
  };
}

export function signPolicyYaml(
  source: string,
  privateKeyPem: string,
  publicKeyPem: string,
): SignedPolicyEnvelope {
  return signCompiledPolicy(compilePolicyYaml(source), privateKeyPem, publicKeyPem);
}

export function verifySignedPolicy(
  envelope: unknown,
  publicKeyPem: string,
): CompiledPolicy {
  const parsed = SignedPolicyEnvelopeSchema.safeParse(envelope);
  if (!parsed.success) {
    throw new PolicySignatureError("Signed policy envelope is malformed");
  }
  const compiled = compilePolicyDocument(parsed.data.bundle);
  const expectedFingerprint = fingerprintPublicKey(publicKeyPem);
  if (parsed.data.signature.publicKeyFingerprint !== expectedFingerprint) {
    throw new PolicySignatureError("Policy public key fingerprint mismatch");
  }
  const ok = verifyEd25519(
    compiled.canonical,
    parsed.data.signature.value,
    publicKeyPem,
  );
  if (!ok) {
    throw new PolicySignatureError(
      "Ed25519 policy signature verification failed; refusing to load tampered policy",
    );
  }
  return compiled;
}

export function verifyPolicyYamlAndSignature(params: {
  readonly yamlSource: string;
  readonly signatureB64: string;
  readonly publicKeyPem: string;
}): CompiledPolicy {
  const compiled = compilePolicyYaml(params.yamlSource);
  const ok = verifyEd25519(compiled.canonical, params.signatureB64, params.publicKeyPem);
  if (!ok) {
    throw new PolicySignatureError(
      "Ed25519 policy signature verification failed; refusing to load tampered policy",
    );
  }
  return compiled;
}
