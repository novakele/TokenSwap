import { describe, expect, it } from "vitest";

import { hostHeader, parseAbsoluteUrl, resolveLocation } from "../src";

describe("parseAbsoluteUrl", () => {
  it("parses host, explicit port, path and query", () => {
    expect(parseAbsoluteUrl("http://localhost:8180/a/b?x=1")).toEqual({
      tls: false,
      host: "localhost",
      port: 8180,
      target: "/a/b?x=1",
    });
  });

  it("defaults the port by scheme and the path to /", () => {
    expect(parseAbsoluteUrl("https://sp.test")).toEqual({
      tls: true,
      host: "sp.test",
      port: 443,
      target: "/",
    });
    expect(parseAbsoluteUrl("http://sp.test")?.port).toBe(80);
  });

  it("rejects a non-absolute or non-http URL", () => {
    expect(parseAbsoluteUrl("/just/a/path")).toBeUndefined();
    expect(parseAbsoluteUrl("ftp://sp.test/")).toBeUndefined();
  });
});

describe("resolveLocation", () => {
  const base = parseAbsoluteUrl("http://sp.test:8180/app/start")!;

  it("takes an absolute Location as is (cross-host hop)", () => {
    const r = resolveLocation(base, "http://idp.test:8083/sso?SAMLRequest=z");
    expect(r).toEqual({
      tls: false,
      host: "idp.test",
      port: 8083,
      target: "/sso?SAMLRequest=z",
    });
  });

  it("resolves a root-absolute path against the base host", () => {
    expect(resolveLocation(base, "/acs?x=1")).toEqual({
      tls: false,
      host: "sp.test",
      port: 8180,
      target: "/acs?x=1",
    });
  });

  it("resolves a scheme-relative Location keeping the scheme", () => {
    expect(resolveLocation(base, "//idp.test/sso")?.host).toBe("idp.test");
    expect(resolveLocation(base, "//idp.test/sso")?.tls).toBe(false);
  });

  it("resolves a relative path against the base directory", () => {
    expect(resolveLocation(base, "next")?.target).toBe("/app/next");
  });
});

describe("hostHeader", () => {
  it("adds the port only when it is not the scheme default", () => {
    expect(hostHeader({ tls: false, host: "sp.test", port: 8180, target: "/" })).toBe(
      "sp.test:8180",
    );
    expect(hostHeader({ tls: false, host: "sp.test", port: 80, target: "/" })).toBe(
      "sp.test",
    );
    expect(hostHeader({ tls: true, host: "sp.test", port: 443, target: "/" })).toBe(
      "sp.test",
    );
  });
});

describe("parseAbsoluteUrl control-char host", () => {
  it("rejects a host carrying CR/LF (header-injection via Location)", () => {
    expect(
      parseAbsoluteUrl("https://evil.com\r\nX-Injected: 1/x"),
    ).toBeUndefined();
  });
});
