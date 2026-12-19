import { describe, expect, it } from "vitest";

import { earliestJwtExpMs, jwtExpMs } from "../src/jwt";

/** Build a (signature-less) JWT with the given payload, base64url-encoded. */
function jwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" }))
    .toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

describe("jwtExpMs", () => {
  it("reads the exp claim in epoch ms", () => {
    expect(jwtExpMs(jwt({ sub: "u1", exp: 1_700_000_000 }))).toBe(
      1_700_000_000_000,
    );
  });

  it("finds exp regardless of claim order and with other claims present", () => {
    const token = jwt({
      iss: "shop.test",
      name: "Alex Martín", // multi-byte, must not corrupt the ASCII exp run
      exp: 1_800_000_000,
      scope: "read write",
    });
    expect(jwtExpMs(token)).toBe(1_800_000_000_000);
  });

  it("returns undefined for a token with no exp", () => {
    expect(jwtExpMs(jwt({ sub: "u1" }))).toBeUndefined();
  });

  it("returns undefined for non-JWT strings", () => {
    expect(jwtExpMs("not-a-jwt")).toBeUndefined();
    expect(jwtExpMs("")).toBeUndefined();
    expect(jwtExpMs("a.b")).toBeUndefined(); // decodes, but carries no exp
    expect(jwtExpMs("abc.%%%.sig")).toBeUndefined(); // payload not base64
  });

  it("rejects a non-positive or non-numeric exp", () => {
    expect(jwtExpMs(jwt({ exp: 0 }))).toBeUndefined();
    expect(jwtExpMs(jwt({ exp: "soon" }))).toBeUndefined();
  });

  it("never throws on arbitrary input", () => {
    for (const s of ["...", "a.b.c.d", "ÿ.ÿ.ÿ", "x".repeat(5000)]) {
      expect(() => jwtExpMs(s)).not.toThrow();
    }
  });
});

describe("earliestJwtExpMs", () => {
  it("picks the soonest expiry among the captured values", () => {
    const vars = {
      ACCESS: jwt({ exp: 1_700_000_500 }),
      ID: jwt({ exp: 1_700_000_100 }),
      CSRF: "plain-non-jwt-value",
    };
    expect(earliestJwtExpMs(vars)).toBe(1_700_000_100_000);
  });

  it("returns undefined when no value is a JWT with exp", () => {
    expect(earliestJwtExpMs({ A: "abc", B: "def" })).toBeUndefined();
  });
});
