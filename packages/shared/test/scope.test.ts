import { describe, expect, it } from "vitest";

import { hostMatches, requestMatches } from "../src";

describe("hostMatches", () => {
  it("matches an exact host, case-insensitively", () => {
    expect(hostMatches(["api.shop.test"], "api.shop.test")).toBe(true);
    expect(hostMatches(["API.Shop.Test"], "api.shop.test")).toBe(true);
    expect(hostMatches(["api.shop.test"], "auth.shop.test")).toBe(false);
  });

  it("matches a *.domain wildcard across subdomains", () => {
    expect(hostMatches(["*.shop.test"], "api.shop.test")).toBe(true);
    expect(hostMatches(["*.shop.test"], "a.b.shop.test")).toBe(true);
    expect(hostMatches(["*.shop.test"], "shop.test")).toBe(false);
    expect(hostMatches(["*.shop.test"], "evil-shop.test")).toBe(false);
    expect(hostMatches(["*.shop.test"], "notshop.test")).toBe(false);
  });

  it("checks every entry and ignores blanks", () => {
    expect(hostMatches([" ", "api.shop.test"], "api.shop.test")).toBe(true);
    expect(hostMatches([], "api.shop.test")).toBe(false);
    expect(hostMatches(["*.shop.test"], "")).toBe(false);
  });
});

describe("requestMatches", () => {
  const GET = { method: "GET", path: "/api/users" };

  it("matches anything when the filter is absent or empty", () => {
    expect(requestMatches(undefined, GET)).toBe(true);
    expect(requestMatches({}, GET)).toBe(true);
    expect(requestMatches({ methods: [], paths: [] }, GET)).toBe(true);
  });

  it("filters by method, case-insensitively", () => {
    expect(requestMatches({ methods: ["get", "POST"] }, GET)).toBe(true);
    expect(
      requestMatches({ methods: ["POST"] }, { method: "GET", path: "/x" }),
    ).toBe(false);
  });

  it("filters by path prefix (any of the list)", () => {
    const m = { paths: ["/api/", "/v2/"] };
    expect(requestMatches(m, { method: "GET", path: "/api/users" })).toBe(true);
    expect(requestMatches(m, { method: "GET", path: "/v2/items" })).toBe(true);
    expect(requestMatches(m, { method: "GET", path: "/public/x" })).toBe(false);
  });

  it("requires both method and path when both are set", () => {
    const m = { methods: ["GET"], paths: ["/api/"] };
    expect(requestMatches(m, { method: "GET", path: "/api/u" })).toBe(true);
    expect(requestMatches(m, { method: "POST", path: "/api/u" })).toBe(false);
    expect(requestMatches(m, { method: "GET", path: "/pub" })).toBe(false);
  });
});
