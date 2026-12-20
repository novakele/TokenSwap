import { describe, expect, it } from "vitest";

import { compileRegex, looksRiskyRegex } from "../src";

describe("compileRegex", () => {
  it("compiles a valid pattern and caches the same instance", () => {
    const a = compileRegex("foo\\d+");
    const b = compileRegex("foo\\d+");
    expect(a).toBeInstanceOf(RegExp);
    expect(a).toBe(b); // reused from cache, not recompiled
    expect(a?.test("foo12")).toBe(true);
  });

  it("returns undefined for an invalid pattern instead of throwing", () => {
    expect(compileRegex("(")).toBeUndefined();
    expect(compileRegex("a{2,1}")).toBeUndefined();
    // a second call for the same bad pattern is still undefined (cached)
    expect(compileRegex("(")).toBeUndefined();
  });
});

describe("looksRiskyRegex", () => {
  it("flags nested-quantifier shapes prone to catastrophic backtracking", () => {
    for (const p of ["(a+)+", "(a*)*", "(.*)+", "(ab+)*", "(\\d+|x){2,}"]) {
      expect(looksRiskyRegex(p)).toBe(true);
    }
  });

  it("does not flag ordinary patterns", () => {
    for (const p of [
      "",
      "UNAUTHENTICATED",
      "a+",
      "\\d+",
      "(foo|bar)",
      '"code":\\s*"UNAUTHENTICATED"',
      "^\\{",
      "error",
    ]) {
      expect(looksRiskyRegex(p)).toBe(false);
    }
  });

  it("flags identical-alternation ReDoS but not distinct alternatives", () => {
    for (const p of ["(a|a)*", "(a|a)+$", "(\\w|\\w)*", "x(a|a){2,}y"])
      expect(looksRiskyRegex(p)).toBe(true);
    for (const p of ["(foo|bar)+", "(https?|ftp)*", "(a|b|c)+"])
      expect(looksRiskyRegex(p)).toBe(false);
  });
});
