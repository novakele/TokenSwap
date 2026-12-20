/**
 * Pure, platform-neutral token decoder — a superset of `jwt.ts`. Given a captured
 * value it reports what the value most likely is (JWT, Base64URL, Base64, Hex,
 * URL-encoded or plain text) and, where possible, the decoded text, a parsed
 * claims object and an expiry. Used by the UI to preview a captured secret and by
 * refresh to read a non-JWT expiry (SAML `NotOnOrAfter`, `exp`, `expires_at`).
 *
 * No `atob` / `Buffer` / `TextDecoder` / `new URL` (`decodeURIComponent` is plain
 * ECMAScript and allowed), like the rest of `shared`. Never throws.
 */

import { jwtExpMs } from "./jwt";

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

export interface DecodedToken {
  kind: "jwt" | "base64url" | "base64" | "hex" | "url" | "plain";
  /** "JWT" | "Base64URL" | "Base64" | "Hex" | "URL-encoded" | "Plain text" */
  label: string;
  /** Decoded text, for the non-JWT kinds. */
  text?: string;
  /** Parsed JSON object — a JWT payload, or base64 that decodes to a JSON object. */
  claims?: Record<string, unknown>;
  /** Expiry in epoch milliseconds, if one can be read. */
  expMs?: number;
}

/**
 * Decode a base64 / base64url string to a Latin1 byte-string — each decoded byte
 * as one char code (0–255). `undefined` if the input is not base64. Copied from
 * `jwt.ts`'s `base64UrlToLatin1`; it accepts both alphabets by normalising `-_`.
 */
function b64ToBytes(input: string): string | undefined {
  const s = input
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .replace(/\s+/g, "")
    .replace(/=+$/g, "");
  if (s === "" || /[^A-Za-z0-9+/]/.test(s)) return undefined;
  let out = "";
  let buffer = 0;
  let bits = 0;
  for (const ch of s) {
    const v = B64.indexOf(ch);
    if (v < 0) return undefined;
    buffer = (buffer << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out += String.fromCharCode((buffer >> bits) & 0xff);
      buffer &= (1 << bits) - 1;
    }
  }
  return out;
}

/** Decode a validated even-length hex string to a Latin1 byte-string. */
function hexToBytes(value: string): string {
  let out = "";
  for (let i = 0; i < value.length; i += 2) {
    out += String.fromCharCode(parseInt(value.slice(i, i + 2), 16));
  }
  return out;
}

/**
 * Assemble a Latin1 byte-string (char codes 0–255) into a UTF-8 string, decoding
 * 1–4 byte sequences. `undefined` if the bytes are not valid UTF-8, so the caller
 * can fall back to the raw Latin1 byte-string.
 */
function utf8FromLatin1(bytes: string): string | undefined {
  let out = "";
  const n = bytes.length;
  let i = 0;
  while (i < n) {
    const b0 = bytes.charCodeAt(i);
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
      i += 1;
      continue;
    }
    let needed: number;
    let cp: number;
    let min: number;
    if ((b0 & 0xe0) === 0xc0) {
      needed = 1;
      cp = b0 & 0x1f;
      min = 0x80;
    } else if ((b0 & 0xf0) === 0xe0) {
      needed = 2;
      cp = b0 & 0x0f;
      min = 0x800;
    } else if ((b0 & 0xf8) === 0xf0) {
      needed = 3;
      cp = b0 & 0x07;
      min = 0x10000;
    } else {
      return undefined;
    }
    if (i + needed >= n) return undefined;
    for (let k = 1; k <= needed; k += 1) {
      const b = bytes.charCodeAt(i + k);
      if ((b & 0xc0) !== 0x80) return undefined;
      cp = (cp << 6) | (b & 0x3f);
    }
    // Reject overlong encodings, surrogates and out-of-range code points.
    if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
      return undefined;
    }
    out += String.fromCodePoint(cp);
    i += needed + 1;
  }
  return out;
}

/**
 * "Mostly printable": no NUL byte, and at most ~10% of the (pre-UTF8-assembly)
 * bytes are control chars — anything outside `\t \n \r` and 0x20–0x7E.
 */
function printable(bytes: string): boolean {
  if (bytes.length === 0) return false;
  let control = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    const c = bytes.charCodeAt(i);
    if (c === 0) return false;
    const ok = c === 9 || c === 10 || c === 13 || (c >= 0x20 && c <= 0x7e);
    if (!ok) control += 1;
  }
  return control <= bytes.length * 0.1;
}

/** Turn bytes into text, preferring a UTF-8 reading and falling back to Latin1. */
function toText(bytes: string): string {
  return utf8FromLatin1(bytes) ?? bytes;
}

/** Parse `text` as JSON and return it only if it is a non-null, non-array object. */
function jsonObject(text: string): Record<string, unknown> | undefined {
  try {
    const v: unknown = JSON.parse(text);
    if (v !== null && typeof v === "object" && !Array.isArray(v)) {
      return v as Record<string, unknown>;
    }
  } catch {
    // not JSON
  }
  return undefined;
}

/**
 * Classify a captured value, trying each kind in order and returning the first
 * that fits: JWT, Base64URL, Base64, Hex, URL-encoded, then Plain text.
 */
export function decodeToken(value: string): DecodedToken {
  // 1. JWT: 2–3 dot segments whose payload decodes to a JSON object.
  const parts = value.split(".");
  if (parts.length === 2 || parts.length === 3) {
    const bytes = b64ToBytes(parts[1] ?? "");
    if (bytes !== undefined) {
      const claims = jsonObject(toText(bytes));
      if (claims !== undefined) {
        return { kind: "jwt", label: "JWT", claims, expMs: jwtExpMs(value) };
      }
    }
  }

  // 2. Base64URL (also surface claims if it decodes to a JSON object).
  if (/^[A-Za-z0-9_-]{2,}={0,2}$/.test(value)) {
    const bytes = b64ToBytes(value);
    if (bytes !== undefined && printable(bytes)) {
      const text = toText(bytes);
      const token: DecodedToken = {
        kind: "base64url",
        label: "Base64URL",
        text,
      };
      const claims = jsonObject(text);
      if (claims !== undefined) token.claims = claims;
      return token;
    }
  }

  // 3. Base64.
  if (/^[A-Za-z0-9+/]{2,}={0,2}$/.test(value)) {
    const bytes = b64ToBytes(value);
    if (bytes !== undefined && printable(bytes)) {
      return { kind: "base64", label: "Base64", text: toText(bytes) };
    }
  }

  // 4. Hex (even length ≥ 2).
  if (
    /^[0-9a-fA-F]+$/.test(value) &&
    value.length >= 2 &&
    value.length % 2 === 0
  ) {
    const bytes = hexToBytes(value);
    if (printable(bytes)) {
      return { kind: "hex", label: "Hex", text: toText(bytes) };
    }
  }

  // 5. URL-encoded: has a %XX escape that decodeURIComponent changes.
  if (/%[0-9a-fA-F]{2}/.test(value)) {
    try {
      const decoded = decodeURIComponent(value);
      if (decoded !== value) {
        return { kind: "url", label: "URL-encoded", text: decoded };
      }
    } catch {
      // malformed escape — fall through
    }
  }

  // 6. Plain text.
  return { kind: "plain", label: "Plain text", text: value };
}

/**
 * Read an expiry (epoch ms) from a token: a JWT `exp`, else a `NotOnOrAfter`
 * (SAML), `exp` or `expires_at` found in the decoded text. Never guesses from a
 * bare, unlabelled number. `undefined` if none is present.
 */
export function tokenExpMs(value: string): number | undefined {
  const jwt = jwtExpMs(value);
  if (jwt !== undefined) return jwt;

  const bytes = b64ToBytes(value);
  const haystack = bytes !== undefined ? toText(bytes) : value;

  // A SAML assertion can carry several NotOnOrAfter constraints; use the
  // earliest valid one (a later hole 401s), and skip unparseable ones so a bad
  // first value doesn't mask a good later one (then fall through to exp below).
  let saml: number | undefined;
  for (const m of haystack.matchAll(/NotOnOrAfter="([^"]+)"/g)) {
    const ms = Date.parse(m[1] ?? "");
    if (Number.isFinite(ms) && ms > 0 && (saml === undefined || ms < saml))
      saml = ms;
  }
  if (saml !== undefined) return saml;
  const exp = /"exp"\s*:\s*(\d+)/.exec(haystack);
  if (exp) {
    const ms = Number(exp[1]) * 1000;
    if (Number.isFinite(ms) && ms > 0) return ms;
  }
  const expiresAt = /"expires_at"\s*:\s*(\d+)/.exec(haystack);
  if (expiresAt) {
    const ms = Number(expiresAt[1]) * 1000;
    if (Number.isFinite(ms) && ms > 0) return ms;
  }
  return undefined;
}

/** The soonest `tokenExpMs` across the captured values, or `undefined`. */
export function earliestExpMs(
  vars: Record<string, string>,
): number | undefined {
  let min: number | undefined;
  for (const v of Object.values(vars)) {
    const exp = tokenExpMs(v);
    if (exp !== undefined && (min === undefined || exp < min)) min = exp;
  }
  return min;
}
