import { describe, expect, it } from "vitest";

import { ARENA_SCENARIOS } from "../lib/arena";

describe("red-team arena catalog", () => {
  it("exposes live attack scenarios without embedding mock results", () => {
    expect(ARENA_SCENARIOS.length).toBeGreaterThanOrEqual(6);
    expect(ARENA_SCENARIOS.every((scenario) => typeof scenario.run === "function")).toBe(true);
  });
});
