import { describe, expect, it } from "vitest";

import {
  type Config,
  coerceConfig,
  parseConfig,
  serializeConfig,
} from "../src";

const sample: Config = {
  profiles: [
    {
      id: "p1",
      name: "Shop",
      hosts: ["api.shop.test"],
      sequence: [
        {
          id: "s1",
          name: "Log in",
          host: "api.shop.test",
          port: 443,
          tls: true,
          raw: "POST /login HTTP/1.1\r\nHost: api.shop.test\r\n\r\n{}",
        },
      ],
      rules: [
        {
          id: "r1",
          name: "ACCESS_TOKEN",
          method: "json",
          pattern: "$.access_token",
          from: "body",
          step: 0,
        },
      ],
      replace: [
        { location: "header", name: "Authorization", format: "Bearer {{ACCESS_TOKEN}}" },
        { location: "form", name: "token", format: "{{ACCESS_TOKEN}}" },
      ],
      refresh: { mode: "interval", minutes: 30, onUnauthorized: true },
    },
  ],
};

describe("config import/export", () => {
  it("round-trips a config through serialize + parse", () => {
    const restored = parseConfig(serializeConfig(sample));
    expect(restored).toEqual(sample);
  });

  it("preserves healthCheck and liveCaptures across export + import", () => {
    const withExtras: Config = {
      profiles: [
        {
          ...sample.profiles[0]!,
          liveCaptures: [
            {
              id: "lc1",
              name: "CSRF",
              method: "regex",
              pattern: 'name="csrf" value="([^"]+)"',
              from: "body",
            },
          ],
          healthCheck: {
            request: {
              id: "hc1",
              name: "Health check",
              host: "api.shop.test",
              port: 443,
              tls: true,
              raw: "GET /api/me HTTP/1.1\r\nHost: api.shop.test\r\n\r\n",
            },
            status: [200, 204],
            bodyMatches: '"email"',
            bodyAbsent: "please log in",
          },
        },
      ],
    };
    const restored = parseConfig(serializeConfig(withExtras));
    expect(restored).toEqual(withExtras);
  });

  it("writes a versioned export envelope", () => {
    const parsed: unknown = JSON.parse(serializeConfig(sample));
    expect(parsed).toMatchObject({ format: "tokenswap", version: 1 });
  });

  it("coerces a bare { profiles } object (e.g. from storage)", () => {
    const restored = coerceConfig({ profiles: sample.profiles });
    expect(restored.profiles[0]?.id).toBe("p1");
  });

  it("rejects non-JSON text", () => {
    expect(() => parseConfig("not json {")).toThrow(/valid JSON/);
  });

  it("rejects an object with no profiles array", () => {
    expect(() => coerceConfig({ foo: 1 })).toThrow(/profiles/);
  });

  it("clamps a zero, negative, or NaN refresh interval", () => {
    const make = (minutes: number) => ({
      profiles: [
        {
          id: "x",
          name: "x",
          hosts: ["h"],
          sequence: [],
          rules: [],
          replace: [],
          refresh: { mode: "interval", minutes },
        },
      ],
    });
    expect(coerceConfig(make(0)).profiles[0]?.refresh.minutes).toBe(1);
    expect(coerceConfig(make(-5)).profiles[0]?.refresh.minutes).toBe(1);
    expect(coerceConfig(make(30)).profiles[0]?.refresh.minutes).toBe(30);
    // NaN is dropped, so resolveVars falls back to its default.
    expect(coerceConfig(make(NaN)).profiles[0]?.refresh.minutes).toBeUndefined();
  });

  it("sanitises refresh statusCodes and keeps onAuthenticate", () => {
    const make = (statusCodes: unknown, onAuthenticate?: unknown) => ({
      profiles: [
        {
          id: "x",
          name: "x",
          hosts: ["h"],
          sequence: [],
          rules: [],
          replace: [],
          refresh: { mode: "missing", statusCodes, onAuthenticate },
        },
      ],
    });
    // Junk and out-of-range codes are dropped; duplicates removed.
    const r = coerceConfig(make([419, 419, 700, "440", -1, 440.5], true))
      .profiles[0]?.refresh;
    expect(r?.statusCodes).toEqual([419]);
    expect(r?.onAuthenticate).toBe(true);
    // An all-junk list leaves statusCodes unset, and onAuthenticate defaults off.
    const r2 = coerceConfig(make(["x", 99], false)).profiles[0]?.refresh;
    expect(r2?.statusCodes).toBeUndefined();
    expect(r2?.onAuthenticate).toBeUndefined();
  });

  it("rejects a profile with a bad replacement location", () => {
    const bad = {
      profiles: [
        {
          id: "x",
          name: "x",
          hosts: ["h"],
          sequence: [],
          rules: [],
          replace: [{ location: "cookie", name: "a", format: "b" }],
          refresh: { mode: "missing" },
        },
      ],
    };
    expect(() => coerceConfig(bad)).toThrow(/location/);
  });

  it("strips CR/LF from a header replace-target name", () => {
    const cfg = JSON.parse(JSON.stringify(sample)) as Config;
    cfg.profiles[0]!.replace[0]!.name = "X-A\r\nX-Evil: 1";
    const out = coerceConfig(cfg);
    expect(out.profiles[0]!.replace[0]!.name).toBe("X-AX-Evil: 1");
  });
});
