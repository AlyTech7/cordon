import { describe, expect, it } from "vitest";

import { dniValid, nieValid } from "../src/dlp/dni.js";
import { ibanValid } from "../src/dlp/iban.js";
import { luhnValid } from "../src/dlp/luhn.js";
import { scanDlp } from "../src/dlp/scanner.js";
import { shannonEntropy } from "../src/dlp/entropy.js";

describe("checksum validators", () => {
  it("accepts Luhn-valid PANs and rejects near-miss numbers", () => {
    expect(luhnValid("4111111111111111")).toBe(true);
    expect(luhnValid("4111 1111 1111 1111")).toBe(true);
    expect(luhnValid("4111111111111112")).toBe(false);
    expect(luhnValid("1234567890123456")).toBe(false);
  });

  it("validates IBAN with ISO 7064 mod-97", () => {
    expect(ibanValid("ES91 2100 0418 4502 0005 1332")).toBe(true);
    expect(ibanValid("GB82 WEST 1234 5698 7654 32")).toBe(true);
    expect(ibanValid("ES91 2100 0418 4502 0005 1333")).toBe(false);
    expect(ibanValid("ES00 0000 0000 0000 0000 0000")).toBe(false);
  });

  it("validates Spanish DNI and NIE control letters", () => {
    expect(dniValid("12345678Z")).toBe(true);
    expect(dniValid("12345678A")).toBe(false);
    expect(nieValid("X1234567L")).toBe(true);
    expect(nieValid("X1234567A")).toBe(false);
    expect(nieValid("Y1234567X")).toBe(true);
  });
});

describe("DLP scanner", () => {
  it("detects cloud secrets, JWTs, and PEM material", () => {
    const pem = [
      "-----BEGIN PRIVATE KEY-----",
      "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7",
      "-----END PRIVATE KEY-----",
    ].join("\n");
    const jwt =
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    const text = [
      "AKIAIOSFODNN7EXAMPLE",
      "ghp_abcdefghijklmnopqrstuvwxyz1234567890",
      "sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
      ["sk", "live", "abcdefghijklmnopqrstuvwxyz"].join("_"),
      jwt,
      pem,
    ].join("\n");
    const kinds = scanDlp(text).findings.map((item) => item.kind);
    expect(kinds).toEqual(
      expect.arrayContaining([
        "AWS_ACCESS_KEY",
        "GITHUB_TOKEN",
        "ANTHROPIC_KEY",
        "STRIPE_KEY",
        "JWT",
        "PEM_PRIVATE_KEY",
      ]),
    );
  });

  it("detects checksum-valid PII and ignores invalid lookalikes", () => {
    const valid = scanDlp(
      "card 4111111111111111 iban ES9121000418450200051332 dni 12345678Z mail ops@cordon.example",
    );
    expect(valid.findings.map((item) => item.kind)).toEqual(
      expect.arrayContaining(["CREDIT_CARD", "IBAN", "SPANISH_DNI", "EMAIL"]),
    );

    const invalid = scanDlp(
      "card 4111111111111112 iban ES9121000418450200051333 dni 12345678A",
    );
    expect(invalid.findings.map((item) => item.kind)).not.toEqual(
      expect.arrayContaining(["CREDIT_CARD", "IBAN", "SPANISH_DNI"]),
    );
  });

  it("flags high-entropy secrets only with nearby credential context", () => {
    const secret = "A9f3K2mQ7pL0xV1nB8cD4eR6tY5uI3oP";
    expect(shannonEntropy(secret)).toBeGreaterThan(4);
    const withContext = scanDlp(`api_key=${secret}`);
    expect(withContext.findings.some((item) => item.kind === "HIGH_ENTROPY_SECRET")).toBe(
      true,
    );
    const withoutContext = scanDlp(`the value ${secret} is a random identifier`);
    expect(
      withoutContext.findings.some((item) => item.kind === "HIGH_ENTROPY_SECRET"),
    ).toBe(false);
  });
});
