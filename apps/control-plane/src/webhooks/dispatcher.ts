import { createHmac, timingSafeEqual } from "node:crypto";

export interface WebhookTarget {
  readonly url: string;
  readonly secret: string;
}

export function signWebhookBody(secret: string, body: string): string {
  return createHmac("sha256", secret).update(body, "utf8").digest("hex");
}

export function verifyWebhookSignature(
  secret: string,
  body: string,
  signatureHex: string,
): boolean {
  const expected = Buffer.from(signWebhookBody(secret, body), "hex");
  const actual = Buffer.from(signatureHex, "hex");
  if (expected.length !== actual.length) {
    return false;
  }
  return timingSafeEqual(expected, actual);
}

export class WebhookDispatcher {
  constructor(private readonly targets: readonly WebhookTarget[]) {}

  async dispatch(event: Record<string, unknown>): Promise<void> {
    const body = JSON.stringify(event);
    await Promise.all(
      this.targets.map(async (target) => {
        const signature = signWebhookBody(target.secret, body);
        try {
          await fetch(target.url, {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "x-cordon-signature": `sha256=${signature}`,
            },
            body,
          });
        } catch {
          // Delivery failures are recorded by the caller through audit metadata if needed.
        }
      }),
    );
  }
}
