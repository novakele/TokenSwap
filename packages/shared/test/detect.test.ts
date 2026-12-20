import { describe, expect, it } from "vitest";

import { detectFlows, type HistoryExchange } from "../src";

const ex = (over: Partial<HistoryExchange>): HistoryExchange => ({
  host: "api.shop.test",
  request: "GET / HTTP/1.1\r\nHost: api.shop.test\r\n\r\n",
  response: "HTTP/1.1 200 OK\r\n\r\n",
  ...over,
});

const json = (value: unknown): string =>
  `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n${JSON.stringify(value)}`;

describe("detectFlows hostile input", () => {
  it("does not crash on a deeply-nested JSON body", () => {
    let nested: unknown = "deep";
    for (let i = 0; i < 4000; i++) nested = { a: nested };
    expect(() => detectFlows([ex({ response: json(nested) })])).not.toThrow();
  });
});

describe("detectFlows", () => {
  it("OAuth2: correlates a JSON access_token reused as a Bearer header", () => {
    const flows = detectFlows([
      ex({
        request: "POST /oauth/token HTTP/1.1\r\nHost: api.shop.test\r\n\r\ngrant_type=client_credentials",
        response: json({ access_token: "oauth-at-abc12345", token_type: "Bearer" }),
      }),
      ex({
        request:
          "GET /api/me HTTP/1.1\r\nHost: api.shop.test\r\nAuthorization: Bearer oauth-at-abc12345\r\n\r\n",
      }),
    ]);

    expect(flows).toHaveLength(1);
    const flow = flows[0]!;
    expect(flow.confidence).toBe("high");
    expect(flow.profile.rules[0]).toMatchObject({
      name: "ACCESS_TOKEN",
      method: "json",
      pattern: "$.access_token",
      from: "body",
    });
    expect(flow.profile.replace[0]).toEqual({
      location: "header",
      name: "Authorization",
      format: "Bearer {{ACCESS_TOKEN}}",
    });
    expect(flow.profile.hosts).toEqual(["api.shop.test"]);
  });

  it("carries the captured port and TLS onto the step, defaulting to 443/true", () => {
    const [plain] = detectFlows([
      ex({
        port: 80,
        tls: false,
        request: "POST /auth/login HTTP/1.1\r\nHost: api.shop.test\r\n\r\n{}",
        response: json({ access_token: "plain-at-abc12345" }),
      }),
      ex({
        port: 80,
        tls: false,
        request:
          "GET /api/me HTTP/1.1\r\nHost: api.shop.test\r\nAuthorization: Bearer plain-at-abc12345\r\n\r\n",
      }),
    ]);
    expect(plain!.profile.sequence[0]).toMatchObject({ port: 80, tls: false });

    const [secure] = detectFlows([
      ex({
        request: "POST /auth/login HTTP/1.1\r\nHost: api.shop.test\r\n\r\n{}",
        response: json({ access_token: "secure-at-abc12345" }),
      }),
      ex({
        request:
          "GET /api/me HTTP/1.1\r\nHost: api.shop.test\r\nAuthorization: Bearer secure-at-abc12345\r\n\r\n",
      }),
    ]);
    expect(secure!.profile.sequence[0]).toMatchObject({ port: 443, tls: true });
  });

  it("Session cookie: correlates Set-Cookie reused in a Cookie header", () => {
    const flows = detectFlows([
      ex({
        request: "POST /login HTTP/1.1\r\nHost: api.shop.test\r\n\r\n{}",
        response: "HTTP/1.1 302 Found\r\nSet-Cookie: session=sess-abc12345; Path=/; HttpOnly\r\n\r\n",
      }),
      ex({
        request: "GET /account HTTP/1.1\r\nHost: api.shop.test\r\nCookie: session=sess-abc12345\r\n\r\n",
      }),
    ]);

    const flow = flows[0]!;
    expect(flow.confidence).toBe("high");
    expect(flow.profile.rules[0]).toMatchObject({
      name: "SESSION",
      method: "regex",
      pattern: "session=([^;]+)",
      from: "headers",
    });
    expect(flow.profile.replace[0]).toEqual({
      location: "header",
      name: "Cookie",
      format: "session={{SESSION}}",
    });
  });

  it("JWT with no observed reuse is a medium suggestion defaulting to Authorization", () => {
    const jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGV4In0.FAKEsig";
    const flows = detectFlows([
      ex({
        request: "POST /login HTTP/1.1\r\nHost: api.shop.test\r\n\r\n{}",
        response: json({ token: jwt }),
      }),
    ]);

    expect(flows).toHaveLength(1);
    const flow = flows[0]!;
    expect(flow.confidence).toBe("medium");
    expect(flow.profile.rules[0]?.name).toBe("TOKEN");
    expect(flow.profile.replace[0]).toEqual({
      location: "header",
      name: "Authorization",
      format: "Bearer {{TOKEN}}",
    });
  });

  it("de-duplicates the same flow seen several times", () => {
    const issuer = ex({
      request: "POST /oauth/token HTTP/1.1\r\nHost: api.shop.test\r\n\r\ngrant_type=client_credentials",
      response: json({ access_token: "oauth-at-abc12345" }),
    });
    const user = ex({
      request:
        "GET /api/me HTTP/1.1\r\nHost: api.shop.test\r\nAuthorization: Bearer oauth-at-abc12345\r\n\r\n",
    });
    const flows = detectFlows([issuer, user, issuer, user]);
    expect(flows).toHaveLength(1);
  });

  it("ignores responses with no token-like values", () => {
    const flows = detectFlows([
      ex({ response: json({ message: "ok", count: 5, page: "1" }) }),
      ex({ request: "GET /api/items HTTP/1.1\r\nHost: api.shop.test\r\n\r\n" }),
    ]);
    expect(flows).toEqual([]);
  });

  it("ranks correlated (high) flows before uncorrelated (medium) ones", () => {
    const jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.FAKEsig";
    const flows = detectFlows([
      ex({ request: "POST /a HTTP/1.1\r\nHost: api.shop.test\r\n\r\n{}", response: json({ token: jwt }) }),
      ex({
        request: "POST /oauth/token HTTP/1.1\r\nHost: api.shop.test\r\n\r\n{}",
        response: json({ access_token: "oauth-at-abc12345" }),
      }),
      ex({
        request:
          "GET /api/me HTTP/1.1\r\nHost: api.shop.test\r\nAuthorization: Bearer oauth-at-abc12345\r\n\r\n",
      }),
    ]);
    expect(flows[0]?.confidence).toBe("high");
    expect(flows.at(-1)?.confidence).toBe("medium");
  });
});

describe("detectFlows — multi-step & grouped (medium tier)", () => {
  it("OpenID Connect: groups access_token + id_token from one response into one profile", () => {
    const flows = detectFlows([
      ex({
        request: "POST /oauth/token HTTP/1.1\r\nHost: api.shop.test\r\n\r\ngrant_type=authorization_code",
        response: json({ access_token: "oauth-at-aaa11111", id_token: "oidc-id-bbb22222" }),
      }),
      ex({
        request:
          "GET /api/me HTTP/1.1\r\nHost: api.shop.test\r\nAuthorization: Bearer oauth-at-aaa11111\r\nX-ID-Token: oidc-id-bbb22222\r\n\r\n",
      }),
    ]);

    expect(flows).toHaveLength(1);
    const flow = flows[0]!;
    expect(flow.confidence).toBe("high");
    expect(flow.profile.sequence).toHaveLength(1);

    const names = flow.profile.rules.map((r) => r.name).sort();
    expect(names).toEqual(["ACCESS_TOKEN", "ID_TOKEN"]);
    expect(flow.profile.replace).toEqual(
      expect.arrayContaining([
        { location: "header", name: "Authorization", format: "Bearer {{ACCESS_TOKEN}}" },
        { location: "header", name: "X-ID-Token", format: "{{ID_TOKEN}}" },
      ]),
    );
  });

  it("Refresh token: chains a login that issues a refresh token into the refresh call", () => {
    const flows = detectFlows([
      ex({
        request: "POST /login HTTP/1.1\r\nHost: api.shop.test\r\n\r\n{}",
        response: json({ refresh_token: "refresh-rt-abcdef12" }),
      }),
      ex({
        request:
          "POST /oauth/token HTTP/1.1\r\nHost: api.shop.test\r\n\r\ngrant_type=refresh_token&refresh_token=refresh-rt-abcdef12",
        response: json({ access_token: "oauth-at-xyz98765" }),
      }),
      ex({
        request:
          "GET /api/me HTTP/1.1\r\nHost: api.shop.test\r\nAuthorization: Bearer oauth-at-xyz98765\r\n\r\n",
      }),
    ]);

    const flow = flows.find((f) => f.profile.sequence.length === 2)!;
    expect(flow).toBeDefined();
    expect(flow.confidence).toBe("high");

    // The refresh step is parameterised: the literal refresh token becomes a variable.
    const refreshStep = flow.profile.sequence[1]!;
    expect(refreshStep.raw).toContain("refresh_token={{REFRESH_TOKEN}}");
    expect(refreshStep.raw).not.toContain("refresh-rt-abcdef12");

    // Capture refresh token from step 0, access token from step 1.
    expect(flow.profile.rules).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ name: "REFRESH_TOKEN", step: 0, method: "json" }),
        expect.objectContaining({ name: "ACCESS_TOKEN", step: 1, method: "json" }),
      ]),
    );
    expect(flow.profile.replace[0]).toEqual({
      location: "header",
      name: "Authorization",
      format: "Bearer {{ACCESS_TOKEN}}",
    });
  });

  it("CSRF-then-login: chains a CSRF token from an HTML page into the login request", () => {
    const flows = detectFlows([
      ex({
        request: "GET /login HTTP/1.1\r\nHost: api.shop.test\r\n\r\n",
        response:
          'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><head><meta name="csrf-token" content="csrf-tok-abc12345"></head></html>',
      }),
      ex({
        request:
          'POST /login HTTP/1.1\r\nHost: api.shop.test\r\nX-CSRF-Token: csrf-tok-abc12345\r\nContent-Type: application/json\r\n\r\n{"user":"alex.martin@shop.test"}',
        response: "HTTP/1.1 200 OK\r\nSet-Cookie: session=sess-xyz98765; Path=/; HttpOnly\r\n\r\n",
      }),
      ex({
        request: "GET /account HTTP/1.1\r\nHost: api.shop.test\r\nCookie: session=sess-xyz98765\r\n\r\n",
      }),
    ]);

    const flow = flows.find((f) => f.profile.sequence.length === 2)!;
    expect(flow).toBeDefined();
    expect(flow.confidence).toBe("high");

    const loginStep = flow.profile.sequence[1]!;
    expect(loginStep.raw).toContain("X-CSRF-Token: {{CSRF}}");
    expect(loginStep.raw).not.toContain("csrf-tok-abc12345");

    expect(flow.profile.rules).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ name: "CSRF", step: 0, method: "regex", from: "body" }),
        expect.objectContaining({ name: "SESSION", step: 1, method: "regex", from: "headers" }),
      ]),
    );
    expect(flow.profile.replace[0]).toEqual({
      location: "header",
      name: "Cookie",
      format: "session={{SESSION}}",
    });
  });

  it("detects a token reused in a form-urlencoded body", () => {
    const flows = detectFlows([
      ex({
        request: "POST /oauth/token HTTP/1.1\r\nHost: api.shop.test\r\n\r\ngrant_type=client_credentials",
        response: json({ access_token: "oauth-at-abc12345" }),
      }),
      ex({
        request:
          "POST /api/do HTTP/1.1\r\nHost: api.shop.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\naction=x&token=oauth-at-abc12345",
      }),
    ]);

    const flow = flows[0]!;
    expect(flow.confidence).toBe("high");
    expect(flow.profile.replace[0]).toEqual({
      location: "form",
      name: "token",
      format: "{{ACCESS_TOKEN}}",
    });
  });

  it("collapses a token echoed in both JSON and Set-Cookie into one capture", () => {
    const jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGV4In0.FAKEsig";
    const flows = detectFlows([
      ex({
        request: "POST /login HTTP/1.1\r\nHost: api.shop.test\r\n\r\n{}",
        response: `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: token=${jwt}; Path=/\r\n\r\n${JSON.stringify({ token: jwt })}`,
      }),
      ex({
        request: `GET /api/me HTTP/1.1\r\nHost: api.shop.test\r\nAuthorization: Bearer ${jwt}\r\n\r\n`,
      }),
    ]);

    const flow = flows[0]!;
    expect(flow.confidence).toBe("high");
    // One capture + one replacement, not a duplicate per source.
    expect(flow.profile.rules).toHaveLength(1);
    expect(flow.profile.replace).toHaveLength(1);
    // The JSON path is preferred over the cookie regex.
    expect(flow.profile.rules[0]?.method).toBe("json");
  });

  it("disambiguates two different values that want the same variable name", () => {
    const jwtA = "eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.sigAAAAAAAA";
    const jwtB = "eyJhbGciOiJIUzI1NiJ9.eyJiIjoyfQ.sigBBBBBBBB";
    const flows = detectFlows([
      ex({
        request: "POST /login HTTP/1.1\r\nHost: api.shop.test\r\n\r\n{}",
        response: `HTTP/1.1 200 OK\r\nX-A: ${jwtA}\r\nX-B: ${jwtB}\r\n\r\n`,
      }),
      ex({
        request: `GET /one HTTP/1.1\r\nHost: api.shop.test\r\nAuthorization: Bearer ${jwtA}\r\n\r\n`,
      }),
      ex({
        request: `GET /two HTTP/1.1\r\nHost: api.shop.test\r\nX-Thing: ${jwtB}\r\n\r\n`,
      }),
    ]);

    const flow = flows[0]!;
    const names = flow.profile.rules.map((r) => r.name);
    expect(new Set(names).size).toBe(names.length); // all unique
    expect(names).toContain("TOKEN");
    expect(names.some((n) => /^TOKEN_\d+$/.test(n))).toBe(true);
    // Every replacement references a declared variable.
    const declared = new Set(names.map((n) => `{{${n}}}`));
    for (const t of flow.profile.replace) {
      const used = t.format.match(/\{\{[A-Z0-9_]+\}\}/)?.[0];
      expect(declared.has(used!)).toBe(true);
    }
  });
});
