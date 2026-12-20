import { describe, expect, it } from "vitest";

import { decodeToken, earliestExpMs, tokenExpMs } from "../src/decode";

/** Build a (signature-less) JWT with the given payload, base64url-encoded. */
function jwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" }))
    .toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

describe("decodeToken", () => {
  it("recognises a JWT and reads its claims and exp", () => {
    const d = decodeToken(jwt({ sub: "alex", exp: 9_999_999_999 }));
    expect(d.kind).toBe("jwt");
    expect(d.label).toBe("JWT");
    expect(d.claims?.sub).toBe("alex");
    expect(d.expMs).toBe(9_999_999_999_000);
  });

  it("round-trips a multi-byte UTF-8 claim", () => {
    const d = decodeToken(jwt({ sub: "josé", name: "Álex Martín" }));
    expect(d.kind).toBe("jwt");
    expect(d.claims?.name).toBe("Álex Martín");
  });

  it("decodes Base64URL and surfaces a JSON object as claims", () => {
    const value = Buffer.from(JSON.stringify({ a: 1, b: "x" }))
      .toString("base64url");
    const d = decodeToken(value);
    expect(d.kind).toBe("base64url");
    expect(d.label).toBe("Base64URL");
    expect(d.claims).toEqual({ a: 1, b: "x" });
  });

  it("decodes a Base64 string of plain text", () => {
    // ">>>" encodes to "Pj4+" — the "+" keeps it out of the base64url bucket.
    const value = Buffer.from(">>>").toString("base64");
    expect(value).toBe("Pj4+");
    const d = decodeToken(value);
    expect(d.kind).toBe("base64");
    expect(d.text).toBe(">>>");
  });

  it("decodes Hex", () => {
    const d = decodeToken("6869"); // "hi"
    expect(d.kind).toBe("hex");
    expect(d.text).toBe("hi");
  });

  it("decodes a URL-encoded string", () => {
    const d = decodeToken("hello%20world");
    expect(d.kind).toBe("url");
    expect(d.label).toBe("URL-encoded");
    expect(d.text).toBe("hello world");
  });

  it("leaves a plain non-token word as plain text", () => {
    const d = decodeToken("hello world");
    expect(d.kind).toBe("plain");
    expect(d.text).toBe("hello world");
  });
});

describe("tokenExpMs", () => {
  it("reads a JWT exp", () => {
    expect(tokenExpMs(jwt({ exp: 1_700_000_000 }))).toBe(1_700_000_000_000);
  });

  it("reads a SAML NotOnOrAfter", () => {
    const saml = '<Conditions NotOnOrAfter="2099-01-01T00:00:00Z"/>';
    const ms = tokenExpMs(saml);
    expect(ms).toBeDefined();
    expect(ms).toBeGreaterThan(Date.now());
  });

  it("does not guess from a bare number", () => {
    expect(tokenExpMs("1700000000")).toBeUndefined();
  });
});

describe("earliestExpMs", () => {
  it("picks the soonest expiry across the values", () => {
    const vars = {
      ACCESS: jwt({ exp: 1_700_000_500 }),
      ID: jwt({ exp: 1_700_000_100 }),
      CSRF: "plain-non-token",
    };
    expect(earliestExpMs(vars)).toBe(1_700_000_100_000);
  });

  it("is undefined when no value carries an expiry", () => {
    expect(earliestExpMs({ A: "abc", B: "def" })).toBeUndefined();
  });

  it("reads the earliest valid SAML NotOnOrAfter, skipping a bad first one", () => {
    const later = "2023-11-14T22:13:20Z";
    const earlier = "2023-11-14T22:05:00Z";
    expect(
      tokenExpMs(`<a NotOnOrAfter="${later}"/><b NotOnOrAfter="${earlier}"/>`),
    ).toBe(Date.parse(earlier));
    expect(
      tokenExpMs(`<a NotOnOrAfter="not-a-date"/><b NotOnOrAfter="${later}"/>`),
    ).toBe(Date.parse(later));
  });
});
