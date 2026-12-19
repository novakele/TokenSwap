import { describe, expect, it } from "vitest";

import {
  MAX_CAPTURED_LEN,
  type Profile,
  runSequence,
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
