import { describe, expect, it } from "vitest";

import { type RefreshPolicy, shouldInvalidate } from "../src";

const base: RefreshPolicy = { mode: "missing" };

describe("shouldInvalidate", () => {
  it("does nothing when neither condition is set", () => {
    expect(shouldInvalidate(base, { code: 401, body: "UNAUTHENTICATED" })).toBe(
      false,
    );
    expect(shouldInvalidate(base, { code: 200, body: "" })).toBe(false);
  });

  it("drops on 401/403 only when onUnauthorized is enabled", () => {
    const r: RefreshPolicy = { ...base, onUnauthorized: true };
    expect(shouldInvalidate(r, { code: 401, body: "" })).toBe(true);
    expect(shouldInvalidate(r, { code: 403, body: "" })).toBe(true);
    expect(shouldInvalidate(r, { code: 200, body: "" })).toBe(false);
    expect(shouldInvalidate(r, { code: 500, body: "" })).toBe(false);
  });

  it("drops when the body matches invalidWhen, whatever the status", () => {
    const r: RefreshPolicy = { ...base, invalidWhen: "UNAUTHENTICATED" };
    const graphql =
      '{"errors":[{"message":"Unauthorized","extensions":{"code":"UNAUTHENTICATED"}}],"data":null}';
    expect(shouldInvalidate(r, { code: 200, body: graphql })).toBe(true);
    expect(shouldInvalidate(r, { code: 200, body: '{"data":{"me":1}}' })).toBe(
      false,
    );
  });

  it("treats invalidWhen as a regex", () => {
    const r: RefreshPolicy = { ...base, invalidWhen: '"code":\\s*"UNAUTH\\w+"' };
    expect(
      shouldInvalidate(r, { code: 200, body: '{"code": "UNAUTHENTICATED"}' }),
    ).toBe(true);
    expect(
      shouldInvalidate(r, { code: 200, body: '{"code":"OK"}' }),
    ).toBe(false);
  });

  it("ignores a malformed regex instead of throwing", () => {
    const r: RefreshPolicy = { ...base, invalidWhen: "(" };
    expect(() =>
      shouldInvalidate(r, { code: 200, body: "anything (" }),
    ).not.toThrow();
    expect(shouldInvalidate(r, { code: 200, body: "anything (" })).toBe(false);
  });

  it("drops on an extra status code in statusCodes", () => {
    const r: RefreshPolicy = { ...base, statusCodes: [419, 440] };
    expect(shouldInvalidate(r, { code: 419, body: "" })).toBe(true);
    expect(shouldInvalidate(r, { code: 440, body: "" })).toBe(true);
    expect(shouldInvalidate(r, { code: 200, body: "" })).toBe(false);
    // 401 is NOT covered by statusCodes alone (that is onUnauthorized's job).
    expect(shouldInvalidate(r, { code: 401, body: "" })).toBe(false);
  });

  it("drops on a WWW-Authenticate header only when onAuthenticate is set", () => {
    const off: RefreshPolicy = { ...base };
    const on: RefreshPolicy = { ...base, onAuthenticate: true };
    const sig = { code: 200, body: "", authenticate: 'Bearer realm="api"' };
    expect(shouldInvalidate(off, sig)).toBe(false);
    expect(shouldInvalidate(on, sig)).toBe(true);
    // No header present → no drop.
    expect(shouldInvalidate(on, { code: 200, body: "" })).toBe(false);
    expect(shouldInvalidate(on, { code: 200, body: "", authenticate: "" })).toBe(
      false,
    );
  });

  it("matches any condition when several are set", () => {
    const r: RefreshPolicy = {
      ...base,
      onUnauthorized: true,
      statusCodes: [419],
      onAuthenticate: true,
      invalidWhen: "token_expired",
    };
    expect(shouldInvalidate(r, { code: 401, body: "{}" })).toBe(true);
    expect(shouldInvalidate(r, { code: 419, body: "{}" })).toBe(true);
    expect(
      shouldInvalidate(r, { code: 200, body: "{}", authenticate: "Bearer" }),
    ).toBe(true);
    expect(
      shouldInvalidate(r, { code: 200, body: '{"err":"token_expired"}' }),
    ).toBe(true);
    expect(shouldInvalidate(r, { code: 200, body: "{}" })).toBe(false);
  });
});
