import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";

export interface Ed25519KeyPairPem {
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
}

export function generateEd25519KeyPair(): Ed25519KeyPairPem {
  const pair = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: pair.privateKey
      .export({ type: "pkcs8", format: "pem" })
      .toString(),
  };
}

export function loadPrivateKey(pem: string): KeyObject {
  return createPrivateKey(pem);
}

export function loadPublicKey(pem: string): KeyObject {
  return createPublicKey(pem);
}

export function signEd25519(payload: Buffer | string, privateKeyPem: string): string {
  const key = loadPrivateKey(privateKeyPem);
  const data = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
  return sign(null, data, key).toString("base64");
}

export function verifyEd25519(
  payload: Buffer | string,
  signatureB64: string,
  publicKeyPem: string,
): boolean {
  try {
    const key = loadPublicKey(publicKeyPem);
    const data = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
    const signature = Buffer.from(signatureB64, "base64");
    if (signature.length !== 64) {
      return false;
    }
    return verify(null, data, key, signature);
  } catch {
    return false;
  }
}
