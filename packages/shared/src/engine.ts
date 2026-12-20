import {
  addSetCookies,
  cookieHeaderFor,
  type CookieJar,
  emptyJar,
} from "./cookies";
import { extractToken } from "./extract";
import {
  getHeader,
  parseMessage,
  parseResponse,
  serializeMessage,
  setHeader,
  type SimpleResponse,
} from "./http";
import { headerSafe, substituteVars, upsertCookie, utf8Length } from "./inject";
import { hostMatches } from "./scope";
import type { Profile } from "./types";
import { hostHeader, resolveLocation, type UrlParts } from "./url";

/** What the engine needs to send one request. The backend fills these in. */
export interface SendRequest {
  host: string;
  port: number;
  tls: boolean;
  raw: string;
}

/** Sends a request and returns its response. Injected, so the engine is pure. */
export type Send = (request: SendRequest) => Promise<SimpleResponse>;

/** Longest captured value we keep. A value past this is almost always a
 * mis-targeted rule that grabbed the whole body, so we drop it rather than
 * cache megabytes and inject them into every request. */
export const MAX_CAPTURED_LEN = 64 * 1024;

/** Most redirect hops to follow within one step, so a broken loop cannot spin
 * forever (one obtain still counts as one toward the anti-lockout ceiling). */
export const MAX_REDIRECTS = 10;

const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);

/** Whether a status is a redirect we follow. */
export function isRedirect(status: number): boolean {
  return REDIRECT_CODES.has(status);
}

/** Turn a raw response string into a response the rules can read. */
export function responseFromRaw(raw: string): SimpleResponse {
  return parseResponse(raw);
}

/** The result of running the login sequence: the captured variables and the
 * cookie jar the flow established (for session replay). */
export interface SequenceResult {
  vars: Record<string, string>;
  jar: CookieJar;
}

function startLineParts(raw: string): { method: string; target: string } {
  const line = raw.split(/\r?\n/, 1)[0] ?? "";
  const parts = line.split(" ");
  return { method: parts[0] ?? "GET", target: parts[1] ?? "/" };
}

/** Merge the jar's cookies for a host into a request's Cookie header, so a
 * cookie an earlier hop set is sent back. No-op when the jar holds none. */
function withJarCookies(raw: string, cookies: string): string {
  if (cookies === "") return raw;
  const m = parseMessage(raw);
  const merged = headerSafe(
    upsertCookie(getHeader(m, "Cookie") ?? "", cookies),
  );
  setHeader(m, "Cookie", merged);
  return serializeMessage(m);
}

/** Build the request that follows a redirect: a GET for 301/302/303, or the
 * same method and body for 307/308, with the jar's cookies for the new host. */
function buildFollow(
  prev: UrlParts,
  prevRaw: string,
  status: number,
  location: string,
  jar: CookieJar,
  knownHost: (host: string) => boolean,
): { req: SendRequest; parts: UrlParts } | undefined {
  const parts = resolveLocation(prev, location);
  if (parts === undefined) return undefined;
  // 307/308 preserve the request body — which on a login step holds the
  // credentials. Only resend it to a host the profile already knows; an open
  // redirect to an off-scope host would otherwise leak the credentials there.
  // Unknown hosts are still followed, but downgraded to a bodyless GET.
  const keepMethod =
    (status === 307 || status === 308) && knownHost(parts.host);
  const prevMsg = parseMessage(prevRaw);
  const method = keepMethod ? startLineParts(prevRaw).method : "GET";
  const body = keepMethod ? prevMsg.body : "";
  const headers: string[] = [`Host: ${hostHeader(parts)}`];
  const cookies = cookieHeaderFor(jar, parts.host);
  if (cookies !== "") headers.push(`Cookie: ${cookies}`);
  if (keepMethod && body !== "") {
    const ct = getHeader(prevMsg, "Content-Type");
    if (ct !== undefined) headers.push(`Content-Type: ${ct}`);
    headers.push(`Content-Length: ${String(utf8Length(body))}`);
  }
  const raw = `${method} ${parts.target} HTTP/1.1\r\n${headers.join("\r\n")}\r\n\r\n${body}`;
  return {
    req: { host: parts.host, port: parts.port, tls: parts.tls, raw },
    parts,
  };
}

/**
 * Run the login sequence top to bottom. Before each step is sent, its `{{VAR}}`
 * holes are filled from the variables captured so far and the jar's cookies for
 * that host are merged in, so a later step can use an earlier value or cookie.
 * When the profile opts into `followRedirects`, each step chases 3xx hops
 * (carrying cookies) up to `MAX_REDIRECTS`, and extract rules read the final
 * response. Returns the captured variables and the resulting cookie jar.
 */
export async function runSequenceSession(
  profile: Profile,
  send: Send,
): Promise<SequenceResult> {
  const vars: Record<string, string> = {};
  const jar = emptyJar();
  const follow = profile.followRedirects === true;
  const lastStep = profile.sequence.length - 1;
  // Hosts the profile already involves: its login-sequence steps plus its
  // replay scope. A redirect carrying the credential body may only target one
  // of these (see buildFollow).
  const stepHosts = new Set(
    profile.sequence.map((s) => s.host.trim().toLowerCase()),
  );
  const knownHost = (host: string): boolean =>
    stepHosts.has(host.trim().toLowerCase()) ||
    hostMatches(profile.hosts ?? [], host);
  for (const [index, step] of profile.sequence.entries()) {
    const raw = withJarCookies(
      substituteVars(step.raw, vars),
      cookieHeaderFor(jar, step.host),
    );
    let parts: UrlParts = {
      tls: step.tls,
      host: step.host,
      port: step.port,
      target: startLineParts(raw).target,
    };
    let prevRaw = raw;
    let response = await send({
      host: step.host,
      port: step.port,
      tls: step.tls,
      raw,
    });
    addSetCookies(jar, step.host, response.headers["set-cookie"] ?? []);

    let hops = 0;
    while (follow && isRedirect(response.status) && hops < MAX_REDIRECTS) {
      const location = response.headers["location"]?.[0];
      if (location === undefined) break;
      const next = buildFollow(
        parts,
        prevRaw,
        response.status,
        location,
        jar,
        knownHost,
      );
      if (next === undefined) break;
      response = await send(next.req);
      addSetCookies(jar, next.parts.host, response.headers["set-cookie"] ?? []);
      parts = next.parts;
      prevRaw = next.req.raw;
      hops += 1;
    }

    for (const rule of profile.rules) {
      const target = rule.step ?? lastStep;
      if (target !== index) continue;
      const value = extractToken(rule, response);
      if (value !== undefined && value.length <= MAX_CAPTURED_LEN)
        vars[rule.name] = value;
    }
  }
  return { vars, jar };
}

/** The captured variables only — the common case, and what every existing
 * caller and test expects. */
export async function runSequence(
  profile: Profile,
  send: Send,
): Promise<Record<string, string>> {
  return (await runSequenceSession(profile, send)).vars;
}
