import { describe, expect, it } from "vitest";

import {
  MAX_CAPTURED_LEN,
  type Profile,
  runSequence,
  runSequenceSession,
  type SendRequest,
  type SimpleResponse,
} from "../src";

const sendJson =
  (value: unknown) =>
  async (_request: SendRequest): Promise<SimpleResponse> => ({
    status: 200,
    headers: { "content-type": ["application/json"] },
    rawHeaders: "Content-Type: application/json",
    body: JSON.stringify(value),
  });

const profile = (): Profile => ({
  id: "p",
  name: "p",
  hosts: ["shop.test"],
  sequence: [
    { id: "s1", name: "login", host: "shop.test", port: 443, tls: true, raw: "GET / HTTP/1.1\r\n\r\n" },
  ],
  rules: [{ id: "r1", name: "TOKEN", method: "json", pattern: "$.token", from: "body" }],
  replace: [{ location: "header", name: "Authorization", format: "Bearer {{TOKEN}}" }],
  refresh: { mode: "missing" },
});

describe("captured value size cap", () => {
  it("captures a normal-sized value", async () => {
    const vars = await runSequence(profile(), sendJson({ token: "abc123" }));
    expect(vars.TOKEN).toBe("abc123");
  });

  it("drops an over-long value (a mis-targeted rule that grabbed the body)", async () => {
    const huge = "x".repeat(MAX_CAPTURED_LEN + 1);
    const vars = await runSequence(profile(), sendJson({ token: huge }));
    expect(vars.TOKEN).toBeUndefined();
  });
});

describe("redirect-follow credential scope", () => {
  const loginProfile = (location: string): Profile => ({
    id: "p",
    name: "p",
    hosts: ["idp.shop.test"],
    followRedirects: true,
    sequence: [
      {
        id: "s1",
        name: "login",
        host: "idp.shop.test",
        port: 443,
        tls: true,
        raw: "POST /login HTTP/1.1\r\nHost: idp.shop.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 29\r\n\r\nusername=alex&password=secret",
      },
    ],
    rules: [],
    replace: [],
    refresh: { mode: "missing" },
  });

  const run = async (location: string): Promise<SendRequest[]> => {
    const sent: SendRequest[] = [];
    const responses: SimpleResponse[] = [
      { status: 307, headers: { location: [location] }, rawHeaders: "", body: "" },
      { status: 200, headers: {}, rawHeaders: "", body: "ok" },
    ];
    let i = 0;
    await runSequenceSession(loginProfile(location), async (req) => {
      sent.push(req);
      return responses[i++] ?? responses[1]!;
    });
    return sent;
  };

  it("does not resend the credential body to an off-scope 307 target", async () => {
    const sent = await run("https://evil.attacker.test/collect");
    const follow = sent[1]!;
    expect(follow.host).toBe("evil.attacker.test");
    expect(follow.raw).not.toContain("password=secret"); // body dropped
    expect(follow.raw.startsWith("GET ")).toBe(true); // downgraded to GET
  });

  it("keeps the body on a 307 to a host the profile already knows", async () => {
    const sent = await run("https://idp.shop.test/mfa");
    const follow = sent[1]!;
    expect(follow.host).toBe("idp.shop.test");
    expect(follow.raw).toContain("password=secret");
    expect(follow.raw.startsWith("POST ")).toBe(true);
  });
});
