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

  it("matches either condition when both are set", () => {
    const r: RefreshPolicy = {
      ...base,
      onUnauthorized: true,
      invalidWhen: "token_expired",
    };
    expect(shouldInvalidate(r, { code: 401, body: "{}" })).toBe(true);
    expect(
      shouldInvalidate(r, { code: 200, body: '{"err":"token_expired"}' }),
    ).toBe(true);
    expect(shouldInvalidate(r, { code: 200, body: "{}" })).toBe(false);
  });
});
