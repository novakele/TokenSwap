import { describe, expect, it } from "vitest";

import { hostMatches } from "../src";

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
