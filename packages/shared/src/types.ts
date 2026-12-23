/** The configuration model, shared by the backend and the frontend. */

export type ExtractMethod = "regex" | "json" | "header" | "soap";
export type ReplaceLocation = "header" | "body" | "query" | "form" | "wsse";

/** One request in the login sequence. `raw` may contain `{{VAR}}` holes. */
export interface SequenceStep {
  id: string;
  name: string;
  host: string;
  port: number;
  tls: boolean;
  raw: string;
}

/** How to pull one value out of a response, and what to name it. */
export interface ExtractionRule {
  id: string;
  /** Variable name, referenced elsewhere as `{{name}}`, e.g. ACCESS_TOKEN. */
  name: string;
  method: ExtractMethod;
  /** Regex source, JSON path, header name, or (for `soap`) the local-name of
   * the element to read from the SOAP body/envelope, depending on `method`. */
  pattern: string;
  /** Which part of the response to read (ignored for the header method). */
  from: "body" | "headers";
  /** Index of the sequence step whose response to read; default: the last. */
  step?: number;
}

/** Where to put a captured value in each outgoing request. */
export interface ReplaceTarget {
  location: ReplaceLocation;
  /** Header name, query key, JSON body key, form field name, or (for `wsse`)
   * the WS-Security token element local-name (default `BinarySecurityToken`). */
  name: string;
  /** Value template, e.g. `Bearer {{ACCESS_TOKEN}}`. */
  format: string;
  /** For the Cookie header: upsert this cookie into the existing header instead
   * of replacing the whole header, so other cookies on the request survive. */
  merge?: boolean;
}

/** When to obtain a fresh token. */
export interface RefreshPolicy {
  mode: "missing" | "interval";
  /** For the interval mode: re-obtain after this many minutes. */
  minutes?: number;
  /** Also drop the cached token when the host answers 401/403, so the next
   * request obtains a fresh one. */
  onUnauthorized?: boolean;
  /** Extra status codes (besides 401/403) that also mean the token is no longer
   * valid, e.g. 419 or 440 for session-expired variants. */
  statusCodes?: number[];
  /** Also drop the cached token when the response carries a `WWW-Authenticate`
   * header (RFC 7235) — the server is challenging for fresh credentials. */
  onAuthenticate?: boolean;
  /** Also drop the cached token when the response body matches this regex, for
   * APIs that soft-fail with a 200 (e.g. GraphQL `"code":"UNAUTHENTICATED"`). */
  invalidWhen?: string;
  /** For a JWT value, re-obtain shortly before its `exp` instead of waiting for
   * a 401 — proactive refresh. Applies on top of the mode above. */
  proactiveJwt?: boolean;
  /** How many seconds before a JWT's `exp` to re-obtain (default 30). */
  jwtSkewSeconds?: number;
}

/** A post-login health check: send one request carrying the freshly obtained
 * token and require a healthy response. A failing check counts as a failed
 * login (so a token that does not actually work backs off through the same
 * anti-lockout guard, instead of being trusted and injected everywhere). */
export interface HealthCheck {
  /** The request to send (its `raw` gets the profile's Replace rules + session
   * cookies applied, exactly like live traffic). */
  request: SequenceStep;
  /** Healthy only if the response status is one of these (default: any 2xx). */
  status?: number[];
  /** ...and the body matches this regex (optional). */
  bodyMatches?: string;
  /** ...and the body does NOT match this regex (optional, e.g. a login-form
   * marker that would mean the session is not really authenticated). */
  bodyAbsent?: string;
}

/** An optional filter narrowing a host match to specific requests, so a profile
 * injects only where the token is needed. */
export interface RequestMatch {
  /** Only these HTTP methods (case-insensitive). Empty/absent = any method. */
  methods?: string[];
  /** Only paths starting with one of these prefixes. Empty/absent = any path. */
  paths?: string[];
}

/** One host scope with its sequence, rules and replacements. */
export interface Profile {
  id: string;
  name: string;
  /** Hosts this profile applies to (also map them in Upstream Plugins). An entry
   * is exact (`api.shop.test`), a subdomain wildcard (`*.shop.test`) or a general
   * glob (`*shop.test`) — the same syntax Caido scopes use. */
  hosts: string[];
  /** Hosts to exclude from `hosts` (same syntax); a match here wins. Populated
   * from a linked Caido scope's denylist, but usable on its own. */
  excludeHosts?: string[];
  /** When set, `hosts`/`excludeHosts` are kept in sync with this Caido scope
   * (by id). The frontend resolves it; the backend only ever sees the resolved
   * host lists. */
  scopeId?: string;
  /** When true, `hosts`/`excludeHosts` follow Caido's *currently selected* scope
   * and update when the user switches scopes. Takes precedence over `scopeId`. */
  scopeFollowCurrent?: boolean;
  /** Optional per-request narrowing (methods / path prefixes) within the hosts. */
  match?: RequestMatch;
  sequence: SequenceStep[];
  rules: ExtractionRule[];
  replace: ReplaceTarget[];
  /** Values scraped from LIVE responses (not the login) and injected into later
   * requests — a fresh anti-CSRF token or nonce the app re-issues per page. The
   * freshest value seen wins; reference it as `{{name}}` in a Replace target.
   * These names are exempt from the login's capture check (they arrive from
   * live traffic, not the obtain). */
  liveCaptures?: ExtractionRule[];
  refresh: RefreshPolicy;
  /** Optional post-login health check (see `HealthCheck`). */
  healthCheck?: HealthCheck;
  /** Follow 3xx redirects within each login step, carrying cookies across hops,
   * so a browser-style redirect flow (SAML/SSO, form login) completes in a
   * single obtain instead of one step per hop. */
  followRedirects?: boolean;
  /** Replay the session cookies the login established onto matching live
   * traffic, in addition to any Replace rules — for cookie sessions (e.g. the
   * SP session after SAML SSO), where the "token" is a set of cookies. */
  replaySessionCookies?: boolean;
}

export interface Config {
  profiles: Profile[];
}

export const emptyConfig = (): Config => ({ profiles: [] });

/** One captured variable, as shown by a test run. Length is never revealed. */
export interface TestRunVariable {
  name: string;
  /** A fixed-width mask, shown unless the user asks to reveal the value. */
  masked: string;
  /** The real value, present only when the user asked to reveal it. */
  value?: string;
}

/** The result of running the login sequence once, for the Test run panel. */
export interface TestRunResult {
  ok: boolean;
  /** A short, human message about what happened. */
  message: string;
  variables: TestRunVariable[];
  /** A sample outgoing request with the values injected (masked by default). */
  preview: string;
  /** Non-fatal notes, e.g. a replacement whose value came back empty. */
  warnings: string[];
}

/** Per-profile live-injection state, for the plugin's status line. No secrets. */
export interface ProfileRuntime {
  /** How many times a token has been obtained for this profile. */
  count: number;
  /** When a token was last obtained (epoch ms). */
  obtainedAt?: number;
  /** When obtaining last failed (epoch ms). */
  failedAt?: number;
  /** Consecutive failures (failed/empty login, or a token that keeps being
   * rejected). Drives the backoff and the circuit breaker. */
  failures?: number;
  /** The last failure message (never a token). */
  lastError?: string;
  /** True once a live request has matched this profile — a positive sign the
   * host is mapped in Upstream Plugins and traffic is flowing. */
  seen?: boolean;
  /** How many live requests have had a token injected. */
  injectedCount?: number;
  /** When the last injection happened (epoch ms). */
  lastInjectedAt?: number;
}

/** One recent live injection, for the activity log. Never carries a value. */
export interface InjectionEvent {
  profileId: string;
  method: string;
  path: string;
  at: number;
}

/** Replay one request under several identities to spot broken access control:
 * if two different users (or an unauthenticated baseline) get the same success
 * response, one of them is seeing data it should not. */
export interface MatrixInput {
  raw: string;
  host: string;
  port: number;
  tls: boolean;
  /** Identities to test, by profile id (each injects its own obtained token). */
  profileIds: string[];
  /** Also send the request with no token injected, as a baseline. */
  includeUnauthenticated?: boolean;
}

/** One identity's result in the access-control matrix. Never carries the body —
 * only its size and a fingerprint, since responses can hold sensitive data. */
export interface MatrixRow {
  label: string;
  profileId?: string;
  status: number;
  /** Response body length in bytes. */
  length: number;
  /** `ok` (distinct/denied as expected), `same` (matches another identity —
   * potential broken access control), `denied` (4xx — proper), `error`. */
  verdict: "ok" | "same" | "denied" | "error";
  note: string;
}

export interface MatrixResult {
  rows: MatrixRow[];
  message: string;
}
