import { describe, expect, it } from "vitest";

import {
  applyTargets,
  getHeader,
  parseMessage,
  parseResponse,
  type Profile,
  runSequence,
  type SendRequest,
  type SequenceStep,
  type SimpleResponse,
} from "../src";

/**
 * These tests run the whole obtain -> extract -> replace loop against
 * realistic responses for the auth patterns a tester meets in the field.
 * Every token here is made up; no real hosts or secrets appear.
 */

/** A fake upstream: maps "METHOD /path" (or just "/path") to a raw response. */
function server(routes: Record<string, string>) {
  const sent: SendRequest[] = [];
  const send = async (request: SendRequest): Promise<SimpleResponse> => {
    sent.push(request);
    const { startLine } = parseMessage(request.raw);
    const [method, path] = startLine.split(" ");
    const raw = routes[`${method} ${path}`] ?? routes[path ?? ""];
    if (raw === undefined) throw new Error(`no route for ${startLine}`);
    return parseResponse(raw);
  };
  return { send, sent };
}

const jsonResponse = (value: unknown): string =>
  `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n${JSON.stringify(value)}`;

const step = (over: Partial<SequenceStep>): SequenceStep => ({
  id: "s",
  name: "step",
  host: "api.shop.test",
  port: 443,
  tls: true,
  raw: "",
  ...over,
});

const profile = (over: Partial<Profile>): Profile => ({
  id: "p",
  name: "profile",
  hosts: ["api.shop.test"],
  sequence: [],
  rules: [],
  replace: [],
  refresh: { mode: "missing" },
  ...over,
});

const LIVE = "GET /api/me HTTP/1.1\r\nHost: api.shop.test\r\n\r\n";

describe("auth flows", () => {
  it("OAuth2: access_token from the JSON body into a Bearer header", async () => {
    const { send } = server({
      "POST /oauth/token": jsonResponse({
        access_token: "oauth-at-001",
        token_type: "Bearer",
        expires_in: 3600,
      }),
    });
    const p = profile({
      sequence: [
        step({
          raw:
            "POST /oauth/token HTTP/1.1\r\nHost: api.shop.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ngrant_type=client_credentials",
        }),
      ],
      rules: [
        { id: "r", name: "ACCESS_TOKEN", method: "json", pattern: "$.access_token", from: "body" },
      ],
      replace: [
        { location: "header", name: "Authorization", format: "Bearer {{ACCESS_TOKEN}}" },
      ],
    });

    const vars = await runSequence(p, send);
    expect(vars.ACCESS_TOKEN).toBe("oauth-at-001");
    const out = applyTargets(LIVE, p.replace, vars);
    expect(getHeader(parseMessage(out), "Authorization")).toBe("Bearer oauth-at-001");
  });

  it("JWT: token from a login response into Authorization", async () => {
    const jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGV4In0.FAKEsignature";
    const { send } = server({ "POST /login": jsonResponse({ token: jwt }) });
    const p = profile({
      sequence: [
        step({
          raw:
            'POST /login HTTP/1.1\r\nHost: api.shop.test\r\nContent-Type: application/json\r\n\r\n{"email":"alex.martin@shop.test","password":"demo-pass"}',
        }),
      ],
      rules: [{ id: "r", name: "JWT", method: "json", pattern: "$.token", from: "body" }],
      replace: [{ location: "header", name: "Authorization", format: "Bearer {{JWT}}" }],
    });

    const vars = await runSequence(p, send);
    expect(vars.JWT).toBe(jwt);
    expect(getHeader(parseMessage(applyTargets(LIVE, p.replace, vars)), "Authorization")).toBe(
      `Bearer ${jwt}`,
    );
  });

  it("Refresh token: step 1 logs in, step 2 refreshes using the captured token", async () => {
    const { send, sent } = server({
      "POST /login": jsonResponse({ access_token: "a1-first", refresh_token: "r1-xyz" }),
      "POST /auth/refresh": jsonResponse({ access_token: "a2-fresh" }),
    });
    const p = profile({
      sequence: [
        step({
          name: "login",
          raw:
            'POST /login HTTP/1.1\r\nHost: api.shop.test\r\nContent-Type: application/json\r\n\r\n{"email":"alex.martin@shop.test","password":"demo-pass"}',
        }),
        step({
          name: "refresh",
          raw:
            'POST /auth/refresh HTTP/1.1\r\nHost: api.shop.test\r\nContent-Type: application/json\r\n\r\n{"refresh_token":"{{REFRESH}}"}',
        }),
      ],
      rules: [
        { id: "r1", name: "REFRESH", method: "json", pattern: "$.refresh_token", from: "body", step: 0 },
        { id: "r2", name: "ACCESS", method: "json", pattern: "$.access_token", from: "body", step: 1 },
      ],
      replace: [{ location: "header", name: "Authorization", format: "Bearer {{ACCESS}}" }],
    });

    const vars = await runSequence(p, send);
    expect(vars.REFRESH).toBe("r1-xyz");
    expect(vars.ACCESS).toBe("a2-fresh");
    // The second request actually carried the captured refresh token.
    expect(sent[1]?.raw).toContain('"refresh_token":"r1-xyz"');
  });

  it("OpenID Connect: access_token and id_token captured, both injected", async () => {
    const { send } = server({
      "POST /oidc/token": jsonResponse({
        access_token: "oidc-at",
        id_token: "oidc.id.FAKE",
        token_type: "Bearer",
        expires_in: 300,
      }),
    });
    const p = profile({
      sequence: [
        step({
          raw:
            "POST /oidc/token HTTP/1.1\r\nHost: api.shop.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ngrant_type=authorization_code&code=demo",
        }),
      ],
      rules: [
        { id: "r1", name: "ACCESS", method: "json", pattern: "$.access_token", from: "body" },
        { id: "r2", name: "ID_TOKEN", method: "json", pattern: "$.id_token", from: "body" },
      ],
      replace: [
        { location: "header", name: "Authorization", format: "Bearer {{ACCESS}}" },
        { location: "header", name: "X-ID-Token", format: "{{ID_TOKEN}}" },
      ],
    });

    const vars = await runSequence(p, send);
    const m = parseMessage(applyTargets(LIVE, p.replace, vars));
    expect(getHeader(m, "Authorization")).toBe("Bearer oidc-at");
    expect(getHeader(m, "X-ID-Token")).toBe("oidc.id.FAKE");
  });

  it("Session cookie: captured from Set-Cookie, injected as a Cookie header", async () => {
    const { send } = server({
      "POST /login":
        "HTTP/1.1 302 Found\r\nLocation: /\r\nSet-Cookie: session=sess-abc123; Path=/; HttpOnly; Secure\r\n\r\n",
    });
    const p = profile({
      sequence: [
        step({
          raw:
            'POST /login HTTP/1.1\r\nHost: api.shop.test\r\nContent-Type: application/json\r\n\r\n{"email":"alex.martin@shop.test","password":"demo-pass"}',
        }),
      ],
      rules: [
        { id: "r", name: "SESSION", method: "regex", pattern: "session=([^;]+)", from: "headers" },
      ],
      replace: [{ location: "header", name: "Cookie", format: "session={{SESSION}}" }],
    });

    const vars = await runSequence(p, send);
    expect(vars.SESSION).toBe("sess-abc123");
    expect(getHeader(parseMessage(applyTargets(LIVE, p.replace, vars)), "Cookie")).toBe(
      "session=sess-abc123",
    );
  });

  it("CSRF: token read from an HTML body into a custom header", async () => {
    const { send } = server({
      "GET /form":
        'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<form><input type="hidden" name="csrf_token" value="csrf-7788"></form>',
    });
    const p = profile({
      sequence: [step({ raw: "GET /form HTTP/1.1\r\nHost: api.shop.test\r\n\r\n" })],
      rules: [
        {
          id: "r",
          name: "CSRF",
          method: "regex",
          pattern: 'name="csrf_token" value="([^"]+)"',
          from: "body",
        },
      ],
      replace: [{ location: "header", name: "X-CSRF-Token", format: "{{CSRF}}" }],
    });

    const vars = await runSequence(p, send);
    expect(vars.CSRF).toBe("csrf-7788");
    expect(getHeader(parseMessage(applyTargets(LIVE, p.replace, vars)), "X-CSRF-Token")).toBe(
      "csrf-7788",
    );
  });

  it("replaces an Authorization header that is already present", async () => {
    const { send } = server({ "POST /login": jsonResponse({ token: "fresh" }) });
    const p = profile({
      sequence: [step({ raw: "POST /login HTTP/1.1\r\nHost: api.shop.test\r\n\r\n" })],
      rules: [{ id: "r", name: "T", method: "json", pattern: "$.token", from: "body" }],
      replace: [{ location: "header", name: "Authorization", format: "Bearer {{T}}" }],
    });
    const vars = await runSequence(p, send);
    const stale = "GET /api/me HTTP/1.1\r\nHost: api.shop.test\r\nAuthorization: Bearer stale\r\n\r\n";
    const m = parseMessage(applyTargets(stale, p.replace, vars));
    expect(m.headers.filter(([k]) => k.toLowerCase() === "authorization")).toHaveLength(1);
    expect(getHeader(m, "Authorization")).toBe("Bearer fresh");
  });
});
