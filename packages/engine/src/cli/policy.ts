#!/usr/bin/env node
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, resolve } from "node:path";

function workspaceRoot(): string {
  return process.env.INIT_CWD ?? process.cwd();
}

function resolveFromWorkspace(input: string): string {
  return isAbsolute(input) ? input : resolve(workspaceRoot(), input);
}

import { generateEd25519KeyPair } from "../crypto/ed25519.js";
import { compilePolicyYaml } from "../policy/compiler.js";
import {
  signPolicyYaml,
  verifyPolicyYamlAndSignature,
} from "../policy/signer.js";

function arg(flag: string): string | undefined {
  const index = process.argv.indexOf(flag);
  if (index === -1) {
    return undefined;
  }
  return process.argv[index + 1];
}

function required(flag: string): string {
  const value = arg(flag);
  if (value === undefined) {
    throw new Error(`Missing required argument ${flag}`);
  }
  return value;
}

function usage(): never {
  process.stderr.write(
    [
      "Usage:",
      "  cordon-policy keygen --out-dir policies/keys",
      "  cordon-policy sign --in policies/default.yaml --private-key policies/keys/ed25519.pem --public-key policies/keys/ed25519.pub.pem --out policies/default.signed.json",
      "  cordon-policy verify --in policies/default.yaml --sig policies/default.yaml.sig --public-key policies/keys/ed25519.pub.pem",
      "",
    ].join("\n"),
  );
  process.exit(1);
}

function keygen(): void {
  const outDir = resolveFromWorkspace(arg("--out-dir") ?? "policies/keys");
  mkdirSync(outDir, { recursive: true });
  const pair = generateEd25519KeyPair();
  const privatePath = resolve(outDir, "ed25519.pem");
  const publicPath = resolve(outDir, "ed25519.pub.pem");
  writeFileSync(privatePath, pair.privateKeyPem, { encoding: "utf8", mode: 0o600 });
  writeFileSync(publicPath, pair.publicKeyPem, { encoding: "utf8" });
  process.stdout.write(`Wrote ${privatePath}\nWrote ${publicPath}\n`);
}

function sign(): void {
  const input = resolveFromWorkspace(required("--in"));
  const privateKeyPem = readFileSync(resolveFromWorkspace(required("--private-key")), "utf8");
  const publicKeyPem = readFileSync(resolveFromWorkspace(required("--public-key")), "utf8");
  const source = readFileSync(input, "utf8");
  const envelope = signPolicyYaml(source, privateKeyPem, publicKeyPem);
  const out = resolveFromWorkspace(arg("--out") ?? `${input}.signed.json`);
  const sigOut = resolveFromWorkspace(arg("--sig-out") ?? `${input}.sig`);
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, `${JSON.stringify(envelope, null, 2)}\n`, "utf8");
  writeFileSync(sigOut, `${envelope.signature.value}\n`, "utf8");
  process.stdout.write(`Signed policy digest ${compilePolicyYaml(source).digest}\n`);
  process.stdout.write(`Wrote ${out}\nWrote ${sigOut}\n`);
}

function verify(): void {
  const input = resolveFromWorkspace(required("--in"));
  const publicKeyPem = readFileSync(resolveFromWorkspace(required("--public-key")), "utf8");
  const signatureB64 = readFileSync(resolveFromWorkspace(required("--sig")), "utf8").trim();
  const compiled = verifyPolicyYamlAndSignature({
    yamlSource: readFileSync(input, "utf8"),
    signatureB64,
    publicKeyPem,
  });
  process.stdout.write(`OK ${compiled.bundle.metadata.name}@${compiled.bundle.metadata.version} ${compiled.digest}\n`);
}

const command = process.argv[2];
try {
  if (command === "keygen") {
    keygen();
  } else if (command === "sign") {
    sign();
  } else if (command === "verify") {
    verify();
  } else {
    usage();
  }
} catch (error) {
  const message = error instanceof Error ? error.message : "unknown error";
  process.stderr.write(`${message}\n`);
  process.exit(1);
}
