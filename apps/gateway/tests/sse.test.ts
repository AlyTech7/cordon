import { describe, expect, it } from "vitest";

import { formatSse, parseSseBuffer } from "../src/sse.js";

describe("SSE framing", () => {
  it("parses complete events and keeps incomplete remainder", () => {
    const parsed = parseSseBuffer("data: {\"a\":1}\n\ndata: {\"b\":");
    expect(parsed.events).toHaveLength(1);
    expect(parsed.events[0]?.data).toBe("{\"a\":1}");
    expect(parsed.rest).toBe("data: {\"b\":");
    expect(formatSse("[DONE]")).toBe("data: [DONE]\n\n");
  });
});
