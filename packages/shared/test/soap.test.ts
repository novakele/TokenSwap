import { describe, expect, it } from "vitest";

import {
  applyTargets,
  extractToken,
  injectWsse,
  parseResponse,
  soapElementText,
  soapHasFault,
} from "../src";

// Canonical fixtures from the shared SOAP contract (identical in Tagvertor).
const F1 = `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><getResult>42</getResult></soap:Body></soap:Envelope>`;
const F2 = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header/><s:Body><ok>yes</ok></s:Body></s:Envelope>`;
const F3 = `<wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><wsse:BinarySecurityToken>TOK123</wsse:BinarySecurityToken></wsse:Security>`;
const F4 = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><t:RequestSecurityTokenResponse xmlns:t="http://docs.oasis-open.org/ws-sx/ws-trust/200512"><t:RequestedSecurityToken><wsse:BinarySecurityToken xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">ABC.DEF</wsse:BinarySecurityToken></t:RequestedSecurityToken></t:RequestSecurityTokenResponse></s:Body></s:Envelope>`;
const F5 = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><faultcode>x</faultcode></s:Fault></s:Body></s:Envelope>`;
const F6 = `not xml`;

const respWith = (body: string) =>
  parseResponse(`HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n${body}`);

describe("soapElementText", () => {
  it("reads a named element's text, namespace-agnostic", () => {
    expect(soapElementText(F1, "getResult")).toBe("42");
    expect(soapElementText(F2, "ok")).toBe("yes");
    expect(soapElementText(F4, "BinarySecurityToken")).toBe("ABC.DEF");
  });
  it("trims surrounding whitespace", () => {
    expect(soapElementText("<a:X> hi \n</a:X>", "X")).toBe("hi");
  });
  it("is undefined when absent, self-closed or empty", () => {
    expect(soapElementText(F1, "Nope")).toBeUndefined();
    expect(soapElementText("<X/>", "X")).toBeUndefined();
    expect(soapElementText("<X></X>", "X")).toBeUndefined();
  });
  it("does not match a longer element name", () => {
    expect(soapElementText("<Token>a</Token>", "Tok")).toBeUndefined();
  });
});

describe("soapHasFault", () => {
  it("detects a SOAP Fault by local-name", () => {
    expect(soapHasFault(F5)).toBe(true);
    expect(soapHasFault(F1)).toBe(false);
    expect(soapHasFault("<FaultTolerant>ok</FaultTolerant>")).toBe(false);
  });
});

describe("extractToken (soap method)", () => {
  it("pulls a token element from an envelope or a bare fragment", () => {
    const rule = {
      id: "r",
      name: "T",
      method: "soap" as const,
      pattern: "BinarySecurityToken",
      from: "body" as const,
    };
    expect(extractToken(rule, respWith(F4))).toBe("ABC.DEF");
    expect(extractToken(rule, respWith(F3))).toBe("TOK123");
  });
  it("is undefined for a Fault, malformed input, or a missing element", () => {
    const rule = (pattern: string) => ({
      id: "r",
      name: "T",
      method: "soap" as const,
      pattern,
      from: "body" as const,
    });
    expect(extractToken(rule("BinarySecurityToken"), respWith(F5))).toBeUndefined();
    expect(extractToken(rule("BinarySecurityToken"), respWith(F6))).toBeUndefined();
    expect(extractToken(rule("Nope"), respWith(F4))).toBeUndefined();
  });
});

describe("injectWsse", () => {
  const countOpen = (xml: string) =>
    (xml.match(/<wsse:BinarySecurityToken[\s>]/g) ?? []).length;

  it("adds a Header + wsse:Security when there is none (SOAP 1.1)", () => {
    const out = injectWsse(F1, "TOK", "BinarySecurityToken");
    expect(out).toContain("<soap:Header>");
    expect(soapElementText(out, "BinarySecurityToken")).toBe("TOK");
    // Body is preserved.
    expect(soapElementText(out, "getResult")).toBe("42");
    expect(countOpen(out)).toBe(1);
  });
  it("fills an empty <Header/> (SOAP 1.2)", () => {
    const out = injectWsse(F2, "TOK", "BinarySecurityToken");
    expect(out).not.toContain("<s:Header/>");
    expect(out).toContain("<s:Header>");
    expect(soapElementText(out, "BinarySecurityToken")).toBe("TOK");
    expect(soapElementText(out, "ok")).toBe("yes");
  });
  it("replaces an existing token (idempotent, no duplicate)", () => {
    const once = injectWsse(F1, "AAA", "BinarySecurityToken");
    const twice = injectWsse(once, "BBB", "BinarySecurityToken");
    expect(soapElementText(twice, "BinarySecurityToken")).toBe("BBB");
    expect(countOpen(twice)).toBe(1);
  });
  it("leaves a non-SOAP body unchanged", () => {
    expect(injectWsse("{}", "TOK", "BinarySecurityToken")).toBe("{}");
  });
});

describe("applyTargets (wsse location)", () => {
  it("injects the token and updates Content-Length", () => {
    const raw =
      "POST /svc HTTP/1.1\r\nHost: shop.test\r\nContent-Type: text/xml\r\n" +
      `Content-Length: ${F1.length}\r\n\r\n${F1}`;
    const out = applyTargets(
      raw,
      [{ location: "wsse", name: "BinarySecurityToken", format: "{{TOK}}" }],
      { TOK: "ZZZ" },
    );
    const body = out.slice(out.indexOf("\r\n\r\n") + 4);
    expect(soapElementText(body, "BinarySecurityToken")).toBe("ZZZ");
    expect(out).toContain(`Content-Length: ${body.length}`);
  });
});
