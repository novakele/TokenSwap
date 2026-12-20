import { describe, expect, it } from "vitest";

import {
  applyTargets,
  extractToken,
  getHeader,
  getJsonPath,
  headerSafe,
  isCookieMerge,
  parseMessage,
  parseResponse,
  referencedVars,
  serializeMessage,
  setHeader,
  substituteVars,
  upsertCookie,
  upsertForm,
} from "../src";

describe("form-urlencoded injection", () => {
  it("upsertForm replaces an existing field and encodes the value", () => {
    expect(upsertForm("grant_type=refresh_token&refresh_token=old", "refresh_token", "n/w+x")).toBe(
      "grant_type=refresh_token&refresh_token=n%2Fw%2Bx",
    );
  });

  it("upsertForm adds a missing field", () => {
    expect(upsertForm("a=1", "b", "2")).toBe("a=1&b=2");
  });

  it("applyTargets injects into a form body and fixes Content-Length", () => {
    const raw =
      "POST /oauth/token HTTP/1.1\r\nHost: api.shop.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\ngrant=foo";
    const out = applyTargets(
      raw,
      [{ location: "form", name: "refresh_token", format: "{{RT}}" }],
      { RT: "abc123" },
    );
    expect(out).toContain("grant=foo&refresh_token=abc123");
    expect(getHeader(parseMessage(out), "Content-Length")).toBe(
      String(Buffer.byteLength("grant=foo&refresh_token=abc123")),
    );
  });
});

describe("parseMessage / serializeMessage", () => {
  it("round-trips a CRLF request", () => {
    const raw = "POST /a HTTP/1.1\r\nHost: api.shop.test\r\nX: 1\r\n\r\nbody=1";
    const m = parseMessage(raw);
    expect(m.startLine).toBe("POST /a HTTP/1.1");
    expect(m.headers).toEqual([
      ["Host", "api.shop.test"],
      ["X", "1"],
    ]);
    expect(m.body).toBe("body=1");
    expect(serializeMessage(m)).toBe(raw);
  });

  it("handles LF-only and missing body", () => {
    const m = parseMessage("GET / HTTP/1.1\nHost: api.shop.test\n\n");
    expect(m.eol).toBe("\n");
    expect(m.body).toBe("");
  });
});

describe("getHeader / setHeader", () => {
  it("reads case-insensitively", () => {
    const m = parseMessage("GET / HTTP/1.1\r\nAuthorization: Bearer x\r\n\r\n");
    expect(getHeader(m, "authorization")).toBe("Bearer x");
  });

  it("replaces an existing header instead of adding a second", () => {
    const m = parseMessage("GET / HTTP/1.1\r\nAuthorization: old\r\n\r\n");
    setHeader(m, "authorization", "Bearer new");
    expect(m.headers).toEqual([["Authorization", "Bearer new"]]);
  });

  it("removes duplicates and appends when missing", () => {
    const m = parseMessage("GET / HTTP/1.1\r\nX: a\r\nX: b\r\n\r\n");
    setHeader(m, "X", "c");
    expect(m.headers).toEqual([["X", "c"]]);
    setHeader(m, "Cookie", "session=1");
    expect(getHeader(m, "cookie")).toBe("session=1");
  });
});

describe("getJsonPath", () => {
  it("reads dotted paths with or without $", () => {
    const obj = { data: { accessToken: "t1" } };
    expect(getJsonPath(obj, "$.data.accessToken")).toBe("t1");
    expect(getJsonPath(obj, "data.accessToken")).toBe("t1");
  });
  it("reads array indexes", () => {
    expect(getJsonPath({ tokens: [{ v: "a" }, { v: "b" }] }, "tokens[1].v")).toBe(
      "b",
    );
  });
  it("stringifies non-string leaves and misses gracefully", () => {
    expect(getJsonPath({ n: 42 }, "n")).toBe("42");
    expect(getJsonPath({ a: 1 }, "a.b")).toBeUndefined();
    expect(getJsonPath({ a: { b: 1 } }, "a")).toBeUndefined();
  });
});

describe("substituteVars", () => {
  it("fills known names and empties unknown ones", () => {
    expect(substituteVars("Bearer {{T}}", { T: "x" })).toBe("Bearer x");
    expect(substituteVars("a {{ T }} b", { T: "x" })).toBe("a x b");
    expect(substituteVars("v={{MISSING}}", {})).toBe("v=");
  });

  it("url-encodes with the |url filter (base64 +/= and & survive a form body)", () => {
    expect(substituteVars("r={{R|url}}", { R: "a+b/c=d&e" })).toBe(
      "r=a%2Bb%2Fc%3Dd%26e",
    );
  });

  it("decodes HTML entities with |unhtml (a hidden field's &amp;)", () => {
    expect(substituteVars("{{A|unhtml}}", { A: "x?a=1&amp;b=2" })).toBe(
      "x?a=1&b=2",
    );
  });

  it("chains filters left to right: unhtml then url (the SAML AuthState case)", () => {
    expect(substituteVars("AuthState={{A|unhtml|url}}", { A: "s:u?a=1&amp;b=2" })).toBe(
      "AuthState=s%3Au%3Fa%3D1%26b%3D2",
    );
  });

  it("leaves an unknown filter as a no-op rather than emptying the value", () => {
    expect(substituteVars("{{T|wat}}", { T: "x" })).toBe("x");
    expect(referencedVars("a {{T|unhtml|url}} b")).toEqual(["T"]);
  });
});

describe("extractToken", () => {
  const resp = parseResponse(
    "HTTP/1.1 200 OK\r\nSet-Cookie: session=abc; Path=/\r\n\r\n" +
      JSON.stringify({ token: "jwt.body.sig" }),
  );
  it("reads a header by name", () => {
    expect(
      extractToken(
        { id: "r", name: "C", method: "header", pattern: "set-cookie", from: "headers" },
        resp,
      ),
    ).toBe("session=abc; Path=/");
  });
  it("uses regex capture group 1, else the whole match", () => {
    expect(
      extractToken(
        { id: "r", name: "S", method: "regex", pattern: "session=([^;]+)", from: "headers" },
        resp,
      ),
    ).toBe("abc");
    expect(
      extractToken(
        { id: "r", name: "S", method: "regex", pattern: "jwt\\.[a-z]+\\.sig", from: "body" },
        resp,
      ),
    ).toBe("jwt.body.sig");
  });
  it("reads a JSON path from the body", () => {
    expect(
      extractToken(
        { id: "r", name: "T", method: "json", pattern: "$.token", from: "body" },
        resp,
      ),
    ).toBe("jwt.body.sig");
  });
});

describe("applyTargets", () => {
  it("replaces a query parameter or adds it", () => {
    const out = applyTargets(
      "GET /search?q=1&token=old HTTP/1.1\r\nHost: api.shop.test\r\n\r\n",
      [{ location: "query", name: "token", format: "{{T}}" }],
      { T: "new" },
    );
    expect(parseMessage(out).startLine).toBe("GET /search?q=1&token=new HTTP/1.1");
    const added = applyTargets(
      "GET /search HTTP/1.1\r\nHost: api.shop.test\r\n\r\n",
      [{ location: "query", name: "token", format: "{{T}}" }],
      { T: "x" },
    );
    expect(parseMessage(added).startLine).toBe("GET /search?token=x HTTP/1.1");
  });

  it("sets a JSON body field and fixes Content-Length", () => {
    const out = applyTargets(
      'POST /a HTTP/1.1\r\nHost: api.shop.test\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}',
      [{ location: "body", name: "token", format: "{{T}}" }],
      { T: "z" },
    );
    const m = parseMessage(out);
    expect(m.body).toBe('{"token":"z"}');
    expect(getHeader(m, "content-length")).toBe("13");
  });

  it("merges a cookie into the existing Cookie header, keeping the others", () => {
    const out = applyTargets(
      "GET /a HTTP/1.1\r\nHost: api.shop.test\r\nCookie: theme=dark; SESSION=old\r\n\r\n",
      [
        {
          location: "header",
          name: "Cookie",
          format: "SESSION={{T}}",
          merge: true,
        },
      ],
      { T: "new" },
    );
    expect(getHeader(parseMessage(out), "cookie")).toBe(
      "theme=dark; SESSION=new",
    );
  });

  it("without merge, the Cookie header is replaced wholesale", () => {
    const out = applyTargets(
      "GET /a HTTP/1.1\r\nHost: api.shop.test\r\nCookie: theme=dark; SESSION=old\r\n\r\n",
      [{ location: "header", name: "Cookie", format: "SESSION={{T}}" }],
      { T: "new" },
    );
    expect(getHeader(parseMessage(out), "cookie")).toBe("SESSION=new");
  });
});

describe("referencedVars", () => {
  it("lists the {{VAR}} names once, in order", () => {
    expect(referencedVars("Bearer {{A}} and {{ B }} and {{A}}")).toEqual([
      "A",
      "B",
    ]);
    expect(referencedVars("no holes")).toEqual([]);
  });
});

describe("upsertCookie", () => {
  it("adds a cookie when none exists", () => {
    expect(upsertCookie("", "SESSION=abc")).toBe("SESSION=abc");
  });
  it("replaces one cookie in place and keeps the rest", () => {
    expect(upsertCookie("a=1; SESSION=old; b=2", "SESSION=new")).toBe(
      "a=1; SESSION=new; b=2",
    );
  });
  it("appends when the name is new", () => {
    expect(upsertCookie("a=1", "SESSION=new")).toBe("a=1; SESSION=new");
  });
});

describe("isCookieMerge", () => {
  it("is true only for a Cookie header target with merge on", () => {
    expect(
      isCookieMerge({ location: "header", name: "Cookie", merge: true }),
    ).toBe(true);
    expect(
      isCookieMerge({ location: "header", name: "cookie", merge: true }),
    ).toBe(true);
    expect(
      isCookieMerge({ location: "header", name: "Authorization", merge: true }),
    ).toBe(false);
    expect(
      isCookieMerge({ location: "header", name: "Cookie", merge: false }),
    ).toBe(false);
    expect(isCookieMerge({ location: "query", name: "Cookie", merge: true })).toBe(
      false,
    );
  });
});

describe("headerSafe and header injection", () => {
  it("strips CR and LF from a value", () => {
    expect(headerSafe("tok\r\nEvil: 1")).toBe("tokEvil: 1");
    expect(headerSafe("plain")).toBe("plain");
  });

  it("applyTargets does not let a captured value split headers", () => {
    const raw = "GET / HTTP/1.1\r\nHost: shop.test\r\n\r\n";
    const out = applyTargets(
      raw,
      [{ location: "header", name: "Authorization", format: "Bearer {{T}}" }],
      { T: "abc\r\nX-Injected: 1" },
    );
    expect(out).toContain("Authorization: Bearer abcX-Injected: 1");
    expect(out).not.toMatch(/\r\nX-Injected: 1/);
  });

  it("strips CR/LF from a replace-target header NAME", () => {
    const out = applyTargets(
      "GET / HTTP/1.1\r\nHost: h\r\n\r\n",
      [{ location: "header", name: "X-A\r\nX-Evil: 1", format: "v" }],
      {},
    );
    expect(out).not.toMatch(/\r\nX-Evil: 1\r\n/); // no injected header line
  });

  it("leaves a JSON array body unchanged (can't set a named field on it)", () => {
    const out = applyTargets(
      "POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n[1,2,3]",
      [{ location: "body", name: "t", format: "SECRET" }],
      {},
    );
    expect(out).toContain("[1,2,3]");
    expect(out).not.toContain("SECRET"); // token not injected, body not reshaped
  });

  it("does not throw url-encoding a lone surrogate", () => {
    expect(() => substituteVars("{{T|url}}", { T: "\uD800" })).not.toThrow();
  });
});
