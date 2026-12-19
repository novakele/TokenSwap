import { describe, it, expect } from "vitest";
import { bodyFingerprint, compareMatrix } from "../src/authztest";

describe("bodyFingerprint", () => {
  it("is stable for the same body", () => {
    expect(bodyFingerprint("hello")).toBe(bodyFingerprint("hello"));
  });

  it("differs for different bodies", () => {
    expect(bodyFingerprint("hello")).not.toBe(bodyFingerprint("world"));
  });
});

describe("compareMatrix", () => {
  it("flags two users with an identical success as broken access control", () => {
    const fp = bodyFingerprint("{\"ssn\":\"000\"}");
    const rows = compareMatrix([
      { label: "User A", status: 200, length: 12, fingerprint: fp },
      { label: "User B", status: 200, length: 12, fingerprint: fp },
    ]);
    expect(rows.map((r) => r.verdict)).toEqual(["same", "same"]);
    expect(rows[0]!.note).toContain("broken access control");
  });

  it("marks a unique success ok and a 403 denied", () => {
    const rows = compareMatrix([
      { label: "User A", status: 200, length: 10, fingerprint: bodyFingerprint("a") },
      { label: "User B", status: 403, length: 5, fingerprint: bodyFingerprint("nope") },
    ]);
    expect(rows[0]!.verdict).toBe("ok");
    expect(rows[1]!.verdict).toBe("denied");
    expect(rows[1]!.note).toBe("access denied (status 403)");
  });

  it("warns the endpoint may be unprotected when an unauthenticated twin matches", () => {
    const fp = bodyFingerprint("public-ish");
    const rows = compareMatrix([
      { label: "Unauthenticated", status: 200, length: 10, fingerprint: fp },
      { label: "User A", status: 200, length: 10, fingerprint: fp },
    ]);
    expect(rows[0]!.verdict).toBe("same");
    expect(rows[1]!.verdict).toBe("same");
    expect(rows[1]!.note).toContain("may not be protected");
  });

  it("marks an errored send as error", () => {
    const rows = compareMatrix([
      { label: "User A", status: 0, length: 0, fingerprint: "", error: "the request timed out" },
    ]);
    expect(rows[0]!.verdict).toBe("error");
    expect(rows[0]!.note).toContain("the request timed out");
  });

  it("marks three distinct successes all ok", () => {
    const rows = compareMatrix([
      { label: "User A", status: 200, length: 1, fingerprint: bodyFingerprint("a") },
      { label: "User B", status: 200, length: 2, fingerprint: bodyFingerprint("bb") },
      { label: "User C", status: 200, length: 3, fingerprint: bodyFingerprint("ccc") },
    ]);
    expect(rows.map((r) => r.verdict)).toEqual(["ok", "ok", "ok"]);
  });

  it("preserves input order", () => {
    const rows = compareMatrix([
      { label: "first", status: 403, length: 0, fingerprint: "" },
      { label: "second", status: 200, length: 1, fingerprint: bodyFingerprint("x") },
      { label: "third", status: 0, length: 0, fingerprint: "", error: "boom" },
    ]);
    expect(rows.map((r) => r.label)).toEqual(["first", "second", "third"]);
  });
});
