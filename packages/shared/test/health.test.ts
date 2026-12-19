import { describe, it, expect } from "vitest";
import { evaluateHealth } from "../src/health";
import type { HealthCheck } from "../src/types";

const req = {
  id: "1",
  name: "v",
  host: "h",
  port: 443,
  tls: true,
  raw: "GET / HTTP/1.1\r\nHost: h\r\n\r\n",
};
const hc = (extra: Partial<HealthCheck> = {}): HealthCheck => ({
  request: req,
  ...extra,
});

describe("evaluateHealth", () => {
  it("passes a 2xx by default", () => {
    expect(evaluateHealth({ status: 200, body: "" }, hc())).toEqual({
      ok: true,
      reason: "healthy",
    });
  });

  it("fails a 401 under the default 2xx rule", () => {
    const r = evaluateHealth({ status: 401, body: "" }, hc());
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("status 401 is not a 2xx");
  });

  it("honours an explicit status list", () => {
    expect(
      evaluateHealth({ status: 204, body: "" }, hc({ status: [200, 204] })).ok,
    ).toBe(true);
    const r = evaluateHealth({ status: 500, body: "" }, hc({ status: [200, 204] }));
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("status 500 is not one of 200, 204");
  });

  it("checks bodyMatches", () => {
    expect(
      evaluateHealth({ status: 200, body: "welcome alex" }, hc({ bodyMatches: "welcome" })).ok,
    ).toBe(true);
    const r = evaluateHealth({ status: 200, body: "nope" }, hc({ bodyMatches: "welcome" }));
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("the response body did not match the expected pattern");
  });

  it("checks bodyAbsent", () => {
    expect(
      evaluateHealth({ status: 200, body: "dashboard" }, hc({ bodyAbsent: "please log in" })).ok,
    ).toBe(true);
    const r = evaluateHealth(
      { status: 200, body: "please log in" },
      hc({ bodyAbsent: "please log in" }),
    );
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("the response body matched the 'absent' pattern");
  });

  it("skips an invalid bodyMatches regex instead of failing", () => {
    expect(
      evaluateHealth({ status: 200, body: "anything" }, hc({ bodyMatches: "(" })).ok,
    ).toBe(true);
  });

  it("skips an invalid bodyAbsent regex instead of failing", () => {
    expect(
      evaluateHealth({ status: 200, body: "anything" }, hc({ bodyAbsent: "[" })).ok,
    ).toBe(true);
  });

  it("reports the status failure before body checks", () => {
    const r = evaluateHealth(
      { status: 403, body: "welcome" },
      hc({ status: [200], bodyMatches: "welcome" }),
    );
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("status 403 is not one of 200");
  });

  it("applies body checks once the status passes", () => {
    expect(
      evaluateHealth(
        { status: 200, body: "welcome, no login form here" },
        hc({ status: [200], bodyMatches: "welcome", bodyAbsent: "login form!!" }),
      ),
    ).toEqual({ ok: true, reason: "healthy" });
  });

  it("never leaks body content in the reason", () => {
    const r = evaluateHealth(
      { status: 200, body: "SECRET-TOKEN-xyz" },
      hc({ bodyMatches: "no-such-marker" }),
    );
    expect(r.reason).not.toContain("SECRET");
  });
});
