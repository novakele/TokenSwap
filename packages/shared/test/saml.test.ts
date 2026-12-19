import { describe, expect, it } from "vitest";

import {
  cookieHeaderFor,
  type Profile,
  runSequence,
  runSequenceSession,
  type SendRequest,
  type SimpleResponse,
} from "../src";

function resp(
  status: number,
  opts: { location?: string; setCookie?: string[]; body?: string } = {},
): SimpleResponse {
  const headers: Record<string, string[]> = {};
  if (opts.location !== undefined) headers["location"] = [opts.location];
  if (opts.setCookie !== undefined) headers["set-cookie"] = opts.setCookie;
  return { status, headers, rawHeaders: "", body: opts.body ?? "" };
}

function parse(req: SendRequest): {
  method: string;
  path: string;
  cookie: string;
  body: string;
} {
  const parts = req.raw.split(/\r?\n\r?\n/);
  const head = parts[0] ?? "";
  const body = parts[1] ?? "";
  const lines = head.split(/\r?\n/);
  const [method = "GET", target = "/"] = (lines[0] ?? "").split(" ");
  const cookieLine = lines.find((l) => l.toLowerCase().startsWith("cookie:"));
  return {
    method,
    path: target.split("?")[0] ?? "/",
    cookie: cookieLine === undefined ? "" : cookieLine.slice(7).trim(),
    body,
  };
}

/** A profile shaped like an SP-initiated SAML login: GET initiate, POST the IdP
 * credentials (AuthState chained), POST the SAMLResponse to the SP ACS. */
function samlProfile(): Profile {
  const step = (id: string, host: string, raw: string): Profile["sequence"][0] => ({
    id,
    name: id,
    host,
    port: host === "idp.test" ? 8083 : 8180,
    tls: false,
    raw,
  });
  return {
    id: "p",
    name: "SAML",
    hosts: ["sp.test"],
    followRedirects: true,
    replaySessionCookies: true,
    sequence: [
      step("s0", "sp.test", "GET /start HTTP/1.1\r\nHost: sp.test:8180\r\n\r\n"),
      step(
        "s1",
        "idp.test",
        "POST /login HTTP/1.1\r\nHost: idp.test:8083\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nusername=user1&password=pw&AuthState={{AuthState}}",
      ),
      step(
        "s2",
        "sp.test",
        "POST /acs HTTP/1.1\r\nHost: sp.test:8180\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nSAMLResponse={{SAMLResponse}}&RelayState={{RelayState}}",
      ),
    ],
    rules: [
      {
        id: "r0",
        name: "AuthState",
        method: "regex",
        pattern: 'name="AuthState" value="([^"]*)"',
        from: "body",
        step: 0,
      },
      {
        id: "r1",
        name: "SAMLResponse",
        method: "regex",
        pattern: 'name="SAMLResponse" value="([^"]*)"',
        from: "body",
        step: 1,
      },
      {
        id: "r2",
        name: "RelayState",
        method: "regex",
        pattern: 'name="RelayState" value="([^"]*)"',
        from: "body",
        step: 1,
      },
    ],
    replace: [],
    refresh: { mode: "missing" },
  };
}

describe("SAML SP-initiated flow through the engine", () => {
  it("follows redirects, chains values and carries cookies to the SP session", async () => {
    const seen: Array<ReturnType<typeof parse> & { host: string }> = [];
    const send = async (req: SendRequest): Promise<SimpleResponse> => {
      const p = parse(req);
      seen.push({ ...p, host: req.host });
      const k = `${req.host} ${p.method} ${p.path}`;
      switch (k) {
        case "sp.test GET /start":
          return resp(302, {
            location: "http://idp.test:8083/sso?SAMLRequest=REQ",
            setCookie: ["SPSESS=sp1; Path=/; HttpOnly"],
          });
        case "idp.test GET /sso":
          return resp(302, {
            location: "http://idp.test:8083/login?AuthState=AS123",
            setCookie: ["IDPSESS=idp1; Path=/; HttpOnly"],
          });
        case "idp.test GET /login":
          return resp(200, {
            body: '<form><input name="AuthState" value="AS123"/></form>',
          });
        case "idp.test POST /login":
          return resp(200, {
            body: '<form action="http://sp.test:8180/acs"><input name="SAMLResponse" value="SRESP"/><input name="RelayState" value="RS1"/></form>',
          });
        case "sp.test POST /acs":
          return resp(303, {
            location: "http://sp.test:8180/app",
            setCookie: ["SPSESS=sp2; Path=/; HttpOnly"],
          });
        case "sp.test GET /app":
          return resp(200, { body: "Welcome Alice" });
        default:
          throw new Error(`unexpected request: ${k}`);
      }
    };

    const { vars, jar } = await runSequenceSession(samlProfile(), send);

    // Dynamic form values were captured and chained.
    expect(vars).toEqual({
      AuthState: "AS123",
      SAMLResponse: "SRESP",
      RelayState: "RS1",
    });

    // The IdP login POST carried the IdP cookie set during the GET redirects,
    // and the chained AuthState.
    const idpPost = seen.find((s) => s.host === "idp.test" && s.method === "POST");
    expect(idpPost?.cookie).toBe("IDPSESS=idp1");
    expect(idpPost?.body).toContain("AuthState=AS123");

    // The ACS POST carried the SP session cookie set on the very first hop,
    // and the chained SAMLResponse / RelayState.
    const acs = seen.find((s) => s.host === "sp.test" && s.path === "/acs");
    expect(acs?.cookie).toBe("SPSESS=sp1");
    expect(acs?.body).toContain("SAMLResponse=SRESP");
    expect(acs?.body).toContain("RelayState=RS1");

    // The post-ACS redirect was followed with the refreshed SP cookie.
    const app = seen.find((s) => s.path === "/app");
    expect(app?.cookie).toBe("SPSESS=sp2");

    // The jar that remains is the replayable SP session (updated to sp2).
    expect(cookieHeaderFor(jar, "sp.test")).toBe("SPSESS=sp2");
    expect(cookieHeaderFor(jar, "idp.test")).toBe("IDPSESS=idp1");
  });

  it("does not follow redirects when the profile has not opted in", async () => {
    const profile = { ...samlProfile(), followRedirects: false };
    const send = async (): Promise<SimpleResponse> =>
      resp(302, {
        location: "http://idp.test:8083/sso?SAMLRequest=REQ",
        setCookie: ["SPSESS=sp1"],
      });
    const { vars, jar } = await runSequenceSession(profile, send);
    expect(vars).toEqual({}); // never reached the login form
    expect(cookieHeaderFor(jar, "sp.test")).toBe("SPSESS=sp1");
  });

  it("stops at the hop cap instead of looping forever", async () => {
    const profile: Profile = {
      ...samlProfile(),
      sequence: samlProfile().sequence.slice(0, 1),
      rules: [],
    };
    let hops = 0;
    const send = async (): Promise<SimpleResponse> => {
      hops += 1;
      return resp(302, { location: "http://sp.test:8180/start" });
    };
    await runSequenceSession(profile, send);
    expect(hops).toBe(11); // the first send + MAX_REDIRECTS (10) follows
  });

  it("runSequence still returns just the variables", async () => {
    const send = async (req: SendRequest): Promise<SimpleResponse> => {
      const p = parse(req);
      if (p.path === "/start")
        return resp(302, { location: "http://idp.test:8083/sso" });
      if (p.path === "/sso")
        return resp(302, { location: "http://idp.test:8083/login" });
      if (p.path === "/login" && p.method === "GET")
        return resp(200, { body: '<input name="AuthState" value="AS123"/>' });
      if (p.path === "/login")
        return resp(200, {
          body: '<input name="SAMLResponse" value="SRESP"/><input name="RelayState" value="RS1"/>',
        });
      return resp(200, { body: "ok" });
    };
    const vars = await runSequence(samlProfile(), send);
    expect(vars.AuthState).toBe("AS123");
  });
});
