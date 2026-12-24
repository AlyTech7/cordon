import { z } from "zod";

export const EnforcementModeSchema = z.enum(["shadow", "enforce"]);
export const FailModeSchema = z.enum(["closed", "open"]);
export const DlpActionSchema = z.enum([
  "ALLOW",
  "REDACT",
  "TOKENIZE",
  "BLOCK",
  "ALERT",
]);

export const PolicyBundleSchema = z
  .object({
    apiVersion: z.literal("cordon/v1"),
    kind: z.literal("PolicyBundle"),
    metadata: z
      .object({
        name: z.string().min(1),
        version: z.string().min(1),
      })
      .strict(),
    spec: z
      .object({
        enforcement: EnforcementModeSchema,
        failMode: FailModeSchema.default("closed"),
        dlp: z
          .object({
            secrets: DlpActionSchema,
            pii: DlpActionSchema,
            pci: DlpActionSchema,
          })
          .strict(),
        injection: z
          .object({
            blockThreshold: z.number().int().min(1).max(100),
            alertThreshold: z.number().int().min(0).max(100),
            grayZoneMin: z.number().int().min(0).max(100).default(40),
            grayZoneMax: z.number().int().min(0).max(100).default(70),
            enableSemanticClassifier: z.boolean().default(false),
          })
          .strict(),
        taint: z
          .object({
            outboundTools: z.array(z.string().min(1)).min(1),
            action: z.enum(["BLOCK", "REQUIRE_APPROVAL"]),
          })
          .strict(),
        canary: z
          .object({
            enabled: z.boolean(),
            injectIntoSystemPrompt: z.boolean().default(true),
          })
          .strict(),
        tools: z
          .object({
            ssrf: z.boolean(),
            shell: z.boolean(),
            sqli: z.boolean(),
            pathTraversal: z.boolean(),
            denyByDefaultUnknownTools: z.boolean().default(false),
            allowedTools: z.array(z.string()).default([]),
          })
          .strict(),
        mcp: z
          .object({
            blockOnPoison: z.boolean(),
            blockOnRugPull: z.boolean(),
            requirePinBeforeCall: z.boolean().default(false),
          })
          .strict(),
        budgets: z
          .object({
            maxRequestsPerMinute: z.number().int().positive(),
            maxTokensPerDay: z.number().int().positive(),
            maxUsdPerDay: z.number().positive(),
          })
          .strict(),
      })
      .strict(),
  })
  .strict();

export type PolicyBundle = z.infer<typeof PolicyBundleSchema>;
export type DlpAction = z.infer<typeof DlpActionSchema>;
export type EnforcementMode = z.infer<typeof EnforcementModeSchema>;

export const SignedPolicyEnvelopeSchema = z
  .object({
    bundle: PolicyBundleSchema,
    signature: z
      .object({
        alg: z.literal("Ed25519"),
        publicKeyFingerprint: z.string().min(1),
        value: z.string().min(1),
        signedAt: z.string().min(1),
      })
      .strict(),
  })
  .strict();

export type SignedPolicyEnvelope = z.infer<typeof SignedPolicyEnvelopeSchema>;
