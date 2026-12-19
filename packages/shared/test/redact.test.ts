import { describe, expect, it } from "vitest";

import { MASK, maskSecret, safeError } from "../src/redact";

describe("maskSecret", () => {
  it("returns the same fixed mask whatever the value, so length never leaks", () => {
    const values = ["", "a", "short", "x".repeat(2000), "Bearer eyJhbGci.payload"];
    for (const v of values) {
      expect(maskSecret(v)).toBe(MASK);
      expect(maskSecret(v).length).toBe(MASK.length);
    }
  });
  it("the mask contains no value characters", () => {
    expect(MASK).toMatch(/^\u2022+$/);
  });
});

describe("safeError", () => {
  const FIXED = new Set([
    "the login ran but captured no token",
    "the login request timed out",
    "the login request failed",
  ]);

  it("maps known shapes to their fixed message", () => {
    expect(safeError(new Error("the login ran but captured no value for X"))).toBe(
      "the login ran but captured no token",
    );
    expect(safeError(new Error("the login request timed out"))).toBe(
      "the login request timed out",
    );
  });

  it("never echoes the raw error text (which could carry a secret)", () => {
    const secret = "Bearer eyJhbGciOiJIUzI1NiJ9.supersecret.signature";
    const out = safeError(new Error(`auth failed with token ${secret}`));
    expect(out).toBe("the login request failed");
    expect(out).not.toContain("secret");
    expect(out).not.toContain(secret);
  });

  it("always returns one of the fixed messages, for any input", () => {
    const inputs: unknown[] = [
      new Error("password=hunter2"),
      "a raw string with a token=abc123",
      { weird: "object" },
      null,
      undefined,
      42,
    ];
    for (const i of inputs) {
      expect(FIXED.has(safeError(i))).toBe(true);
    }
  });
});
