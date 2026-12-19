/**
 * A tiny cookie jar for the login sequence. Pure and platform-neutral.
 *
 * A browser-style session (SAML/SSO, form login) is not one bearer value but a
 * set of cookies the server sets across several redirect hops. The engine keeps
 * one jar while it follows the login, so a cookie set on an early hop is sent
 * back on a later one, and the jar that remains is the "token" TokenSwap replays
 * onto live traffic.
 *
 * Cookies are keyed by host only (lowercased), like a browser treats host vs
 * port: it ignores Domain/Path/Expires attributes, which the local obtain does
 * not need. Replay stays scoped to the profile's hosts, so this never leaks a
 * cookie to a host the user did not configure.
 */

export interface Cookie {
  name: string;
  value: string;
}

/** host (lowercased) -> cookie name -> value. */
export type CookieJar = Record<string, Record<string, string>>;

export function emptyJar(): CookieJar {
  return {};
}

/** Parse one `Set-Cookie` value into its name and value, dropping attributes
 * (`; Path=…; HttpOnly`). Returns undefined if there is no `name=value` pair. */
export function parseSetCookie(raw: string): Cookie | undefined {
  const first = raw.split(";")[0] ?? "";
  const eq = first.indexOf("=");
  if (eq <= 0) return undefined;
  const name = first.slice(0, eq).trim();
  if (name === "") return undefined;
  return { name, value: first.slice(eq + 1).trim() };
}

/** Fold a response's `Set-Cookie` headers into the jar under `host`. A cookie
 * set to an empty value is treated as a deletion (servers clear this way). */
export function addSetCookies(
  jar: CookieJar,
  host: string,
  setCookieValues: readonly string[],
): void {
  const key = host.toLowerCase();
  const bucket = (jar[key] ??= {});
  for (const raw of setCookieValues) {
    const cookie = parseSetCookie(raw);
    if (cookie === undefined) continue;
    if (cookie.value === "") delete bucket[cookie.name];
    else bucket[cookie.name] = cookie.value;
  }
}

/** The cookies held for `host`, as a `a=1; b=2` string for a Cookie header (or
 * to merge via `upsertCookie`). Empty string when the jar holds none. */
export function cookieHeaderFor(jar: CookieJar, host: string): string {
  const bucket = jar[host.toLowerCase()];
  if (bucket === undefined) return "";
  return Object.entries(bucket)
    .map(([name, value]) => `${name}=${value}`)
    .join("; ");
}

/** Whether the jar holds any cookie for `host`. */
export function jarHasHost(jar: CookieJar, host: string): boolean {
  const bucket = jar[host.toLowerCase()];
  return bucket !== undefined && Object.keys(bucket).length > 0;
}

/** Total cookies across all hosts — for a non-secret "N cookies" status. */
export function jarSize(jar: CookieJar): number {
  let n = 0;
  for (const host of Object.keys(jar)) n += Object.keys(jar[host] ?? {}).length;
  return n;
}
