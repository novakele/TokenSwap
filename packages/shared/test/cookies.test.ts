import { describe, expect, it } from "vitest";

import {
  addSetCookies,
  cookieHeaderFor,
  emptyJar,
  jarHasHost,
  jarSize,
  parseSetCookie,
} from "../src";

describe("parseSetCookie", () => {
  it("reads name and value, dropping attributes", () => {
    expect(parseSetCookie("SID=abc; Path=/; HttpOnly")).toEqual({
      name: "SID",
      value: "abc",
    });
  });

  it("keeps a value with = in it", () => {
    expect(parseSetCookie("t=a=b=c; Secure")).toEqual({
      name: "t",
      value: "a=b=c",
    });
  });

  it("returns undefined without a name", () => {
    expect(parseSetCookie("=novalue")).toBeUndefined();
    expect(parseSetCookie("justflag")).toBeUndefined();
  });
});

describe("the jar", () => {
  it("accumulates cookies per host and renders a Cookie header", () => {
    const jar = emptyJar();
    addSetCookies(jar, "sp.test", ["A=1; Path=/", "B=2; HttpOnly"]);
    expect(cookieHeaderFor(jar, "sp.test")).toBe("A=1; B=2");
    expect(cookieHeaderFor(jar, "idp.test")).toBe("");
  });

  it("is host-keyed and case-insensitive on the host", () => {
    const jar = emptyJar();
    addSetCookies(jar, "SP.Test", ["A=1"]);
    expect(cookieHeaderFor(jar, "sp.test")).toBe("A=1");
    expect(jarHasHost(jar, "sp.test")).toBe(true);
    expect(jarHasHost(jar, "other.test")).toBe(false);
  });

  it("updates an existing cookie and deletes one set empty", () => {
    const jar = emptyJar();
    addSetCookies(jar, "sp.test", ["A=1", "B=2"]);
    addSetCookies(jar, "sp.test", ["A=9"]);
    expect(cookieHeaderFor(jar, "sp.test")).toBe("A=9; B=2");
    addSetCookies(jar, "sp.test", ["A=; expires=Thu, 01 Jan 1970 00:00:00 GMT"]);
    expect(cookieHeaderFor(jar, "sp.test")).toBe("B=2");
  });

  it("counts cookies across hosts", () => {
    const jar = emptyJar();
    addSetCookies(jar, "sp.test", ["A=1", "B=2"]);
    addSetCookies(jar, "idp.test", ["C=3"]);
    expect(jarSize(jar)).toBe(3);
  });
});
