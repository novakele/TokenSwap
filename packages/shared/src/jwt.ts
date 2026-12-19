/**
 * Minimal, pure JWT reader — only the `exp` claim, for proactive refresh. No
 * signature check and no full decode: just enough to know when a token expires,
 * so the backend can re-obtain shortly before that instead of waiting for a 401.
 * Platform-neutral (no atob / Buffer), like the rest of `shared`.
 */

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/**
 * Decode a base64url (or base64) segment to a Latin1 string — each decoded byte
 * as one char code. That is enough to regex an ASCII claim (`"exp":123`) out of
 * the payload even when other claims hold multi-byte UTF-8 (those bytes become
 * separate chars but do not corrupt the ASCII run). `undefined` if not base64.
 */
function base64UrlToLatin1(input: string): string | undefined {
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
      // Keep only the not-yet-emitted low bits, so `buffer` cannot grow without
      // bound (and overflow 32-bit) over a long payload.
      buffer &= (1 << bits) - 1;
    }
  }
  return out;
}

/** The `exp` of a JWT in epoch milliseconds, or `undefined` if the string is
 * not a JWT, has no numeric `exp`, or the value is nonsensical. */
export function jwtExpMs(token: string): number | undefined {
  const parts = token.split(".");
  if (parts.length < 2) return undefined;
  const payload = base64UrlToLatin1(parts[1] ?? "");
  if (payload === undefined) return undefined;
  const m = /"exp"\s*:\s*(\d+)/.exec(payload);
  if (m === null) return undefined;
  const secs = Number(m[1]);
  // JWT exp is a NumericDate (seconds since the epoch). Reject nonsense.
  if (!Number.isFinite(secs) || secs <= 0) return undefined;
  return secs * 1000;
}

/** The soonest expiry among any JWT values in the captured variables, or
 * `undefined` if none look like a JWT carrying an `exp`. */
export function earliestJwtExpMs(
  vars: Record<string, string>,
): number | undefined {
  let min: number | undefined;
  for (const v of Object.values(vars)) {
    const exp = jwtExpMs(v);
    if (exp !== undefined && (min === undefined || exp < min)) min = exp;
  }
  return min;
}
