import { describe, expect, it } from "vitest";

import {
  buildTokenRequest,
  defaultGrant,
  discoveryUrl,
  fetchDiscovery,
  parseDiscovery,
  type Send,
  type SimpleResponse,
} from "../src";

const resp = (status: number, body: string): SimpleResponse => ({
  status,
  headers: {},
  rawHeaders: "",
  body,
});

describe("discoveryUrl", () => {
  it("appends the openid-configuration path to an issuer", () => {
    expect(discoveryUrl("https://sso.shop.test/realm")).toBe(
      "https://sso.shop.test/realm/.well-known/openid-configuration",
    );
    expect(discoveryUrl("https://sso.shop.test/realm/")).toBe(
      "https://sso.shop.test/realm/.well-known/openid-configuration",
    );
  });

  it("leaves a URL that already names a well-known document", () => {
    const u = "https://sso.shop.test/.well-known/oauth-authorization-server";
    expect(discoveryUrl(u)).toBe(u);
  });

  it("rejects a non-absolute URL", () => {
    expect(discoveryUrl("sso.shop.test")).toBeUndefined();
  });
});

describe("parseDiscovery", () => {
  const body = JSON.stringify({
    issuer: "https://sso.shop.test",
    token_endpoint: "https://sso.shop.test/token",
    authorization_endpoint: "https://sso.shop.test/authorize",
    grant_types_supported: ["authorization_code", "password"],
  });

  it("reads the endpoints and grants", () => {
    const d = parseDiscovery(body)!;
    expect(d.tokenEndpoint).toBe("https://sso.shop.test/token");
    expect(d.authorizationEndpoint).toBe("https://sso.shop.test/authorize");
    expect(d.grantTypesSupported).toEqual(["authorization_code", "password"]);
  });

  it("is undefined without a token_endpoint or for non-JSON", () => {
    expect(parseDiscovery(JSON.stringify({ issuer: "x" }))).toBeUndefined();
    expect(parseDiscovery("<html>not json</html>")).toBeUndefined();
  });
});

describe("defaultGrant", () => {
  it("prefers password, then client_credentials", () => {
    expect(defaultGrant({ grantTypesSupported: ["password"] })).toBe("password");
    expect(
      defaultGrant({ grantTypesSupported: ["client_credentials"] }),
    ).toBe("client_credentials");
    expect(defaultGrant({})).toBe("password");
  });
});

describe("fetchDiscovery", () => {
  const doc = JSON.stringify({ token_endpoint: "https://sso.shop.test/token" });

  it("GETs the normalised well-known URL and returns the doc", async () => {
    let seen = "";
    const send: Send = (req) => {
      seen = req.raw;
      return Promise.resolve(resp(200, doc));
    };
    const r = await fetchDiscovery(send, "https://sso.shop.test/realm");
    expect(r.ok).toBe(true);
    expect(r.doc?.tokenEndpoint).toBe("https://sso.shop.test/token");
    expect(seen).toContain(
      "GET /realm/.well-known/openid-configuration HTTP/1.1",
    );
    expect(seen).toContain("Host: sso.shop.test");
  });

  it("fails with a reason when the body is not discovery metadata", async () => {
    const send: Send = () => Promise.resolve(resp(404, "not found"));
    const r = await fetchDiscovery(send, "https://sso.shop.test");
    expect(r.ok).toBe(false);
    expect(r.doc).toBeUndefined();
    expect(r.message).toContain("404");
  });

  it("rejects a non-absolute URL without sending", async () => {
    let called = false;
    const send: Send = () => {
      called = true;
      return Promise.resolve(resp(200, doc));
    };
    const r = await fetchDiscovery(send, "sso.shop.test");
    expect(r.ok).toBe(false);
    expect(called).toBe(false);
  });

  it("returns a safe message when send throws", async () => {
    const send: Send = () => Promise.reject(new Error("boom"));
    const r = await fetchDiscovery(send, "https://sso.shop.test");
    expect(r.ok).toBe(false);
    expect(r.message).not.toContain("boom");
  });
});

describe("buildTokenRequest", () => {
  it("builds a form POST to the endpoint with placeholder creds", () => {
    const r = buildTokenRequest("https://sso.shop.test:8443/token", "password")!;
    expect(r).toMatchObject({ host: "sso.shop.test", port: 8443, tls: true });
    expect(r.raw).toContain("POST /token HTTP/1.1");
    expect(r.raw).toContain("Host: sso.shop.test:8443");
    expect(r.raw).toContain("grant_type=password");
    expect(r.raw).toContain("username=USERNAME");
    // No Content-Length — the backend sets it before sending.
    expect(r.raw).not.toMatch(/content-length/i);
  });

  it("uses client_credentials when asked", () => {
    const r = buildTokenRequest("https://sso.shop.test/token", "client_credentials")!;
    expect(r.raw).toContain("grant_type=client_credentials");
    expect(r.raw).toContain("client_secret=CLIENT_SECRET");
  });

  it("rejects a non-absolute endpoint", () => {
    expect(buildTokenRequest("/token", "password")).toBeUndefined();
  });
});

describe("discoveryUrl query/fragment", () => {
  const expected = "https://sso.shop.test/.well-known/openid-configuration";
  it("drops a query or fragment on the issuer before the well-known path", () => {
    expect(discoveryUrl("https://sso.shop.test?x=1")).toBe(expected);
    expect(discoveryUrl("https://sso.shop.test#frag")).toBe(expected);
  });
});
