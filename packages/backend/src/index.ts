import type { DefineAPI, SDK } from "caido:plugin";
import { Body, RequestSpec } from "caido:utils";
import {
  applyTargets,
  bodyFingerprint,
  compareMatrix,
  type Config,
  cookieHeaderFor,
  type CookieJar,
  decide,
  type DetectedFlow,
  detectFlows,
  type DiscoveryResult,
  earliestExpMs,
  emptyConfig,
  evaluateHealth,
  extractToken,
  fetchDiscovery,
  freshGuardState,
  type GuardState,
  headerSafe,
  type HistoryExchange,
  type InjectionEvent,
  injectWsse,
  isCookieMerge,
  jarHasHost,
  LOGIN_TIMEOUT_MS,
  MASK,
  type MatrixInput,
  type MatrixResult,
  parseResponse,
  type Profile,
  type ProfileRuntime,
  recordFailure,
  recordSuccess,
  referencedVars,
  requestMatches,
  runSequenceSession,
  safeError,
  scopeAllows,
  type Send,
  type SequenceResult,
  type SequenceStep,
  setJsonField,
  shouldInvalidate,
  type SimpleResponse,
  substituteVars,
  type TestRunResult,
  upsertCookie,
  upsertForm,
  upsertQuery,
  utf8Length,
} from "shared";

/**
 * The live configuration. The frontend owns persistence (frontend
 * `sdk.storage`) and pushes the whole config here with `saveConfig` on load
 * and after every change, so `onUpstream` always has the current rules.
 */
let config: Config = emptyConfig();

/** Captured variables per profile, with when they were obtained and, for a JWT
 * value, when it expires (epoch ms) — computed once here so proactive refresh
 * does not re-parse the token on every request. */
interface Cached {
  vars: Record<string, string>;
  /** The session cookie jar the login established, replayed when the profile
   * opts into `replaySessionCookies` (SAML / SSO / form sessions). */
  jar: CookieJar;
  at: number;
  exp?: number;
}
const cache = new Map<string, Cached>();

/** In-flight logins, so concurrent requests share one token obtain. */
const inflight = new Map<string, Promise<SequenceResult>>();

/** The freshest value seen for each profile's live-capture rules, scraped from
 * live responses and injected into later requests — a per-page CSRF token or
 * nonce the login itself never sees. Keyed by profile id, then variable name. */
const live = new Map<string, Record<string, string>>();

/** The live Caido response shape the scraper needs (a structural subset). */
interface LiveResponse {
  getCode(): number;
  getHeaders(): Record<string, string[]>;
  getBody(): { toText(): string } | undefined;
}

/** Build the shared `SimpleResponse` from a live response so the same tested
 * `extractToken` reads it. */
function toSimpleResponse(response: LiveResponse): SimpleResponse {
  const headers: Record<string, string[]> = {};
  const lines: string[] = [];
  for (const [name, values] of Object.entries(response.getHeaders())) {
    headers[name.toLowerCase()] = values;
    for (const v of values) lines.push(`${name}: ${v}`);
  }
  return {
    status: response.getCode(),
    headers,
    rawHeaders: lines.join("\r\n"),
    body: response.getBody()?.toText() ?? "",
  };
}

/** Longest live-captured value kept (a fresh CSRF / nonce is short). */
const LIVE_CAPTURE_MAX = 8 * 1024;

/** Scrape each in-scope profile's live-capture rules from a response and keep
 * the freshest value per name. Host-scoped only — it ignores the per-request
 * path filter, because the value often arrives on a different path than the one
 * we inject into (a GET form page issues the CSRF the next POST must echo). */
function scrapeLive(host: string, response: LiveResponse): void {
  const profiles = config.profiles.filter(
    (p) =>
      p.liveCaptures !== undefined &&
      p.liveCaptures.length > 0 &&
      scopeAllows(p.hosts, p.excludeHosts, host),
  );
  if (profiles.length === 0) return;
  const parsed = toSimpleResponse(response);
  for (const p of profiles) {
    let bag: Record<string, string> | undefined;
    for (const rule of p.liveCaptures ?? []) {
      const value = extractToken(rule, parsed);
      if (
        value !== undefined &&
        value !== "" &&
        value.length <= LIVE_CAPTURE_MAX
      ) {
        bag ??= { ...(live.get(p.id) ?? {}) };
        bag[rule.name] = value;
      }
    }
    if (bag !== undefined) live.set(p.id, bag);
  }
}

/** Live-traffic activity per profile, for the UI (never a secret). `seen` means
 * at least one request matched the profile — a positive sign the host is mapped
 * in Upstream Plugins and traffic is flowing. */
interface Activity {
  seen: boolean;
  injectedCount: number;
  lastInjectedAt?: number;
}
const activity = new Map<string, Activity>();
function activityOf(id: string): Activity {
  let a = activity.get(id);
  if (!a) {
    a = { seen: false, injectedCount: 0 };
    activity.set(id, a);
  }
  return a;
}

/** The most recent injections, newest first, for the activity log. Capped, and
 * it never stores a captured value — only where and when a token went in. */
const INJECTION_LOG_MAX = 50;
let injectionLog: InjectionEvent[] = [];

/** Per-profile anti-lockout state. The decision logic is the pure, unit-tested
 * `guard` module in `shared`; the backend only drives it with login outcomes
 * and the current time, and maps it to the UI status line. */
const guards = new Map<string, GuardState>();
function guardOf(id: string): GuardState {
  let g = guards.get(id);
  if (!g) {
    g = freshGuardState();
    guards.set(id, g);
  }
  return g;
}

/** Reject `p` if it has not settled within `ms`. */
function withTimeout<T>(
  p: Promise<T>,
  ms: number,
  message: string,
): Promise<T> {
  // Backend runs in Caido's server runtime, not a browser, so the Promise
  // constructor here is safe (compat targets the frontend bundle).
  // eslint-disable-next-line compat/compat
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(message));
    }, ms);
    p.then(
      (v) => {
        clearTimeout(timer);
        resolve(v);
      },
      (e: unknown) => {
        clearTimeout(timer);
        reject(e instanceof Error ? e : new Error(String(e)));
      },
    );
  });
}

/** How much of a response body the invalidWhen regex scans. */
const BODY_SCAN_LIMIT = 64 * 1024;

/** Worth scanning as text for the invalidWhen rule? Skips obviously-binary
 * content types; an unknown or missing type is treated as text. */
function likelyText(response: {
  getHeader(name: string): string[] | undefined;
}): boolean {
  const ct = (response.getHeader("content-type")?.[0] ?? "").toLowerCase();
  if (ct === "") return true;
  if (/^(image|audio|video|font)\//.test(ct)) return false;
  if (
    /application\/(octet-stream|pdf|zip|gzip|x-gzip|wasm|x-protobuf)/.test(ct)
  )
    return false;
  return true;
}

/** Did the login capture a value for every variable the replacements use? A
 * profile whose replacements reference no variable (all static) always passes. */
function capturedEnough(
  profile: Profile,
  vars: Record<string, string>,
): boolean {
  const names = new Set<string>();
  for (const t of profile.replace)
    for (const n of referencedVars(t.format)) names.add(n);
  // Live-capture names come from live traffic, not the login, so the obtain
  // must not wait for them.
  const liveNames = new Set((profile.liveCaptures ?? []).map((r) => r.name));
  // Require every referenced variable, not just one: a partial capture would
  // inject an empty value, get rejected, and feed the re-obtain loop.
  for (const n of names)
    if (!liveNames.has(n) && (vars[n] ?? "") === "") return false;
  return true;
}

/** A Send backed by Caido. `plugins: false` stops it re-triggering us. */
function makeSend(sdk: SDK): Send {
  return async ({ host, port, tls, raw }) => {
    // Accept hand-typed requests with bare LF line ends, not just CRLF.
    const spec = RequestSpec.parse(raw.replace(/\r?\n/g, "\r\n"));
    // Fix the Content-Length to match the body a hand-typed request may omit.
    const body = spec.getBody()?.toText();
    if (body !== undefined && body !== "") {
      spec.setHeader("Content-Length", String(utf8Length(body)));
    }
    spec.setHost(host);
    spec.setPort(port);
    spec.setTls(tls);
    const sent = await withTimeout(
      sdk.requests.send(spec, { plugins: false, save: false }),
      LOGIN_TIMEOUT_MS,
      "the login request timed out",
    );
    return parseResponse(sent.response.getRaw().toText());
  };
}

/** Apply a profile's Replace rules — and its session cookies — to a raw
 * request, producing the exact bytes live traffic would carry for the obtained
 * token. The same injection path the health check and the access matrix reuse. */
function injectInto(
  profile: Profile,
  result: SequenceResult,
  host: string,
  raw: string,
): string {
  const targets = [...profile.replace];
  if (profile.replaySessionCookies === true) {
    const cookies = cookieHeaderFor(result.jar, host);
    if (cookies !== "")
      targets.push({
        location: "header",
        name: "Cookie",
        format: cookies,
        merge: true,
      });
  }
  return applyTargets(raw, targets, result.vars);
}

/** Send a profile's post-login health-check request carrying the freshly
 * obtained token — the same Replace rules and session cookies live traffic
 * gets — and return just the status and body for `evaluateHealth`. */
async function sendHealthCheck(
  sdk: SDK,
  profile: Profile,
  result: SequenceResult,
  hc: SequenceStep,
): Promise<{ status: number; body: string }> {
  const resp = await makeSend(sdk)({
    host: hc.host,
    port: hc.port,
    tls: hc.tls,
    raw: injectInto(profile, result, hc.host, hc.raw),
  });
  return { status: resp.status, body: resp.body };
}

/** Obtain a token once, sharing a single login across concurrent callers, and
 * record success/failure for the status line. Throws if the login fails or
 * captures nothing the replacements use. */
async function obtain(sdk: SDK, profile: Profile): Promise<SequenceResult> {
  const existing = inflight.get(profile.id);
  if (existing) return existing;
  const run = (async () => {
    const result = await runSequenceSession(profile, makeSend(sdk));
    if (!capturedEnough(profile, result.vars)) {
      throw new Error("the login ran but captured no value for a replacement");
    }
    // A cookie-session profile proves success by establishing cookies for one
    // of its hosts, not by a captured variable; an empty jar means the login
    // failed (so the breaker counts it) rather than a silent empty session.
    if (
      profile.replaySessionCookies === true &&
      !profile.hosts.some((h) => jarHasHost(result.jar, h))
    ) {
      throw new Error("the login ran but established no session cookie");
    }
    // A post-login health check proves the obtained token actually works. A
    // failure throws, so it counts as a failed login through the same breaker —
    // a token that does not work backs off instead of being trusted.
    if (profile.healthCheck) {
      const verdict = evaluateHealth(
        await sendHealthCheck(
          sdk,
          profile,
          result,
          profile.healthCheck.request,
        ),
        profile.healthCheck,
      );
      if (!verdict.ok) {
        throw new Error(`the login's health check failed: ${verdict.reason}`);
      }
    }
    return result;
  })();
  inflight.set(profile.id, run);
  try {
    const result = await run;
    const now = Date.now();
    cache.set(profile.id, {
      vars: result.vars,
      jar: result.jar,
      at: now,
      exp: earliestExpMs(result.vars),
    });
    // The pure guard resets the failed-login count (a successful login proves
    // the credentials are valid) and counts the login toward the obtain ceiling,
    // latching the profile stopped if it is re-obtaining too often.
    guards.set(profile.id, recordSuccess(guardOf(profile.id), now));
    return result;
  } catch (err) {
    guards.set(
      profile.id,
      recordFailure(guardOf(profile.id), Date.now(), safeError(err)),
    );
    throw err;
  } finally {
    inflight.delete(profile.id);
  }
}

/** The cached variables when still valid; otherwise obtain fresh ones. Returns
 * `undefined` when a recent failure is still cooling down, so the caller passes
 * the request through un-injected instead of hammering a failing login. */
async function resolveVars(
  sdk: SDK,
  profile: Profile,
): Promise<SequenceResult | undefined> {
  const hit = cache.get(profile.id);
  if (hit) {
    const now = Date.now();
    let stale = false;
    if (profile.refresh.mode === "interval") {
      // Guard against a 0, negative, or NaN interval (a cleared field), which
      // would make the cache never look fresh and re-obtain on every request.
      const mins = profile.refresh.minutes;
      const ms =
        (typeof mins === "number" && Number.isFinite(mins) && mins >= 1
          ? mins
          : 50) * 60_000;
      if (now - hit.at >= ms) stale = true;
    }
    // Proactive JWT refresh: re-obtain shortly before the token's own `exp`,
    // rather than waiting for a 401. Applies on top of whatever the mode says.
    if (
      !stale &&
      profile.refresh.proactiveJwt === true &&
      hit.exp !== undefined
    ) {
      const skewRaw = profile.refresh.jwtSkewSeconds;
      const skewMs =
        (typeof skewRaw === "number" && Number.isFinite(skewRaw) && skewRaw >= 0
          ? skewRaw
          : 30) * 1000;
      if (now >= hit.exp - skewMs) stale = true;
    }
    if (!stale) return { vars: hit.vars, jar: hit.jar };
    // Stale: drop it so we do not pass a request through un-injected while a
    // token is still cached — the response hook keys off "a token is cached" to
    // tell our traffic from unrelated traffic.
    cache.delete(profile.id);
  }
  // A login is already running: join it rather than start a second one,
  // regardless of the guard (a login in flight is not a new attempt).
  const existing = inflight.get(profile.id);
  if (existing) return existing;
  // Ask the pure guard whether a fresh login is allowed. It returns `false`
  // when the breaker or the obtain ceiling has stopped the profile, or while a
  // recent failure is still backing off — the anti-lockout guarantee. The
  // request then passes through un-injected rather than hammering the login.
  if (!decide(guards.get(profile.id) ?? freshGuardState(), Date.now()).obtain) {
    return undefined;
  }
  return obtain(sdk, profile);
}

function profileForRequest(
  host: string,
  method: string,
  path: string,
): Profile | undefined {
  return config.profiles.find(
    (p) =>
      (p.replace.length > 0 || p.replaySessionCookies === true) &&
      scopeAllows(p.hosts, p.excludeHosts, host) &&
      requestMatches(p.match, { method, path }),
  );
}

function getConfig(_sdk: SDK): Config {
  return config;
}

/** Forget everything tracked for one profile (cached token, in-flight login,
 * and the whole guard state: backoff, breaker and storm latch). */
function resetProfileState(id: string): void {
  cache.delete(id);
  inflight.delete(id);
  live.delete(id);
  guards.delete(id);
  activity.delete(id);
  injectionLog = injectionLog.filter((e) => e.profileId !== id);
}

/** A canonical JSON string with object keys sorted at every depth, so two
 * profiles that are semantically identical but serialise their keys in a
 * different order compare equal (a reordered round-trip must not look changed). */
function stableKey(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableKey).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([k, v]) => `${JSON.stringify(k)}:${stableKey(v)}`);
    return `{${entries.join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

function saveConfig(_sdk: SDK, next: Config): void {
  // Reset per-profile runtime only where the profile's definition actually
  // changed (or was removed). The frontend re-pushes the whole config on every
  // page mount and before every Test run; clearing everything each time would
  // re-arm a tripped circuit breaker just by viewing the page, defeating the
  // anti-lockout guard. A no-op save now changes nothing (key order aside).
  const prev = new Map(config.profiles.map((p) => [p.id, stableKey(p)]));
  const nextIds = new Set(next.profiles.map((p) => p.id));
  for (const p of next.profiles) {
    if (prev.get(p.id) !== stableKey(p)) resetProfileState(p.id);
  }
  for (const id of new Set([
    ...cache.keys(),
    ...guards.keys(),
    ...inflight.keys(),
  ])) {
    if (!nextIds.has(id)) resetProfileState(id);
  }
  config = next;
}

/** The live-injection state per profile id, for the UI status line. */
function getRuntime(_sdk: SDK): Record<string, ProfileRuntime> {
  const out: Record<string, ProfileRuntime> = {};
  for (const id of new Set([...guards.keys(), ...activity.keys()])) {
    const g = guards.get(id);
    const a = activity.get(id);
    out[id] = {
      count: g?.count ?? 0,
      obtainedAt: g?.obtainedAt,
      failedAt: g?.failedAt,
      failures: g?.failures,
      lastError: g?.lastError,
      seen: a?.seen,
      injectedCount: a?.injectedCount,
      lastInjectedAt: a?.lastInjectedAt,
    };
  }
  return out;
}

/** The recent live injections, newest first (for the activity log). */
function getInjectionLog(_sdk: SDK): InjectionEvent[] {
  return injectionLog.slice();
}

/** Run one profile's sequence now and report what was captured, redacted. */
async function testRun(
  sdk: SDK,
  profileId: string,
  reveal: boolean,
): Promise<TestRunResult> {
  const profile = config.profiles.find((p) => p.id === profileId);
  if (!profile) {
    return {
      ok: false,
      message: "Profile not found.",
      variables: [],
      preview: "",
      warnings: [],
    };
  }
  try {
    const { vars, jar } = await runSequenceSession(profile, makeSend(sdk));
    // A manual Test run reports what it captured; it must NOT touch the live
    // cache or clear a tripped breaker / the failure count (so it only bumps the
    // UI counters here, never `recordSuccess`). Writing the live cache or
    // resetting failures would let a one-off successful test silently re-enable
    // a login that keeps getting rejected in live traffic. Recovery from a
    // tripped breaker happens by fixing the profile and Saving.
    const g = guardOf(profile.id);
    guards.set(profile.id, {
      ...g,
      count: g.count + 1,
      obtainedAt: Date.now(),
    });
    const shown: Record<string, string> = {};
    const variables = Object.entries(vars).map(([name, value]) => {
      shown[name] = reveal ? value : MASK;
      return reveal ? { name, masked: MASK, value } : { name, masked: MASK };
    });
    const host = profile.hosts[0]?.replace(/^\*\./, "api.") ?? "api.shop.test";
    const sample = `GET /api/example HTTP/1.1\r\nHost: ${host}\r\n\r\n`;
    let preview = applyTargets(sample, profile.replace, shown);
    const count = variables.length;

    // Session replay: count the cookies the login established across the
    // profile's hosts (never a name or value) and show the replayed Cookie
    // header masked in the preview, so a cookie-session profile — which has no
    // Replace targets — still reports something meaningful.
    let sessionCookies = 0;
    if (profile.replaySessionCookies === true) {
      for (const h of profile.hosts) {
        const ch = cookieHeaderFor(jar, h);
        if (ch !== "") sessionCookies += ch.split("; ").length;
      }
      if (sessionCookies > 0)
        preview = preview.replace(/\r\n\r\n/, `\r\nCookie: ${MASK}\r\n\r\n`);
    }
    // Warn about replacements whose referenced value came back empty. Skip
    // live-capture names: those arrive from live traffic, not this login.
    const empty = new Set<string>();
    const liveNames = new Set((profile.liveCaptures ?? []).map((r) => r.name));
    for (const t of profile.replace)
      for (const n of referencedVars(t.format))
        if (!liveNames.has(n) && (vars[n] ?? "") === "") empty.add(n);
    const warnings: string[] = [];
    if (empty.size > 0) {
      warnings.push(
        `No value was captured for ${[...empty].join(", ")}, so that replacement will be empty.`,
      );
    }
    // Run the health check too, so Test run reports whether the session works.
    // A failure counts toward the breaker (conservative, like a failed test).
    let healthMsg = "";
    if (profile.healthCheck) {
      const verdict = evaluateHealth(
        await sendHealthCheck(
          sdk,
          profile,
          { vars, jar },
          profile.healthCheck.request,
        ),
        profile.healthCheck,
      );
      if (!verdict.ok) {
        guards.set(
          profile.id,
          recordFailure(
            guardOf(profile.id),
            Date.now(),
            `health check: ${verdict.reason}`,
          ),
        );
        return {
          ok: false,
          message: `Health check failed: ${verdict.reason}`,
          variables,
          preview,
          warnings,
        };
      }
      healthMsg = " Session validated.";
    }
    const session =
      sessionCookies > 0
        ? `Established a session (${String(sessionCookies)} cookie${sessionCookies === 1 ? "" : "s"}).`
        : "";
    const valuesMsg =
      count > 0
        ? `Obtained ${String(count)} value${count === 1 ? "" : "s"}.`
        : "The sequence ran but no rule matched.";
    return {
      ok: (count > 0 || sessionCookies > 0) && empty.size === 0,
      message:
        (session === ""
          ? valuesMsg
          : count > 0
            ? `${valuesMsg} ${session}`
            : session) + healthMsg,
      variables,
      preview,
      warnings,
    };
  } catch (err) {
    // A failed Test run counts toward the breaker (conservative: it can only
    // trip a stop, never clear one), so repeatedly testing a broken login still
    // backs off.
    guards.set(
      profile.id,
      recordFailure(guardOf(profile.id), Date.now(), safeError(err)),
    );
    return {
      ok: false,
      message: `Could not obtain a token: ${safeError(err)}`,
      variables: [],
      preview: "",
      warnings: [],
    };
  }
}

/**
 * Read the in-scope proxy history and guess auth flows for the user to review.
 * Read-only; scoped to the given hosts; capped at the most recent 1000 per
 * host so a big project stays responsive.
 */
async function scanHistory(sdk: SDK, hosts: string[]): Promise<DetectedFlow[]> {
  const exchanges: HistoryExchange[] = [];
  for (const rawHost of hosts) {
    const host = rawHost.trim();
    if (host === "") continue;
    const safe = host.replace(/["\\]/g, "");
    const result = await sdk.requests
      .query()
      .filter(`req.host.eq:"${safe}"`)
      .first(1000)
      .execute();
    for (const item of result.items) {
      if (!item.response) continue;
      exchanges.push({
        host,
        port: item.request.getPort(),
        tls: item.request.getTls(),
        request: item.request.getRaw().toText(),
        response: item.response.getRaw().toText(),
      });
    }
  }
  return detectFlows(exchanges);
}

/** Fetch an OAuth2/OIDC discovery document so the frontend can prefill a
 * token-endpoint login step. The GET uses the same `plugins: false` send as a
 * login, so it never re-triggers our own hook; the logic lives in `shared`. */
async function discover(sdk: SDK, url: string): Promise<DiscoveryResult> {
  return fetchDiscovery(makeSend(sdk), url);
}

/** Replay one request under several identities (and optionally with no token)
 * and compare the responses, to spot broken access control — a request that
 * returns the same success for two different users, or for an unauthenticated
 * baseline. Each identity's token is obtained through the normal guard, so this
 * respects the anti-lockout bounds. Returns only status / length / verdict per
 * identity — never a response body, which may hold sensitive data. */
async function runAccessMatrix(
  sdk: SDK,
  input: MatrixInput,
): Promise<MatrixResult> {
  const send = makeSend(sdk);
  const target = { host: input.host, port: input.port, tls: input.tls };
  const observations: Parameters<typeof compareMatrix>[0] = [];
  for (const id of input.profileIds) {
    const profile = config.profiles.find((p) => p.id === id);
    if (!profile) {
      observations.push({
        label: `(unknown profile)`,
        profileId: id,
        status: 0,
        length: 0,
        fingerprint: "",
        error: "profile not found",
      });
      continue;
    }
    try {
      const resolved = await resolveVars(sdk, profile);
      if (resolved === undefined) {
        observations.push({
          label: profile.name,
          profileId: id,
          status: 0,
          length: 0,
          fingerprint: "",
          error: "no token (the login backed off or stopped)",
        });
        continue;
      }
      const raw = injectInto(profile, resolved, input.host, input.raw);
      const resp = await send({ ...target, raw });
      observations.push({
        label: profile.name,
        profileId: id,
        status: resp.status,
        length: utf8Length(resp.body),
        fingerprint: bodyFingerprint(resp.body),
      });
    } catch (err) {
      observations.push({
        label: profile.name,
        profileId: id,
        status: 0,
        length: 0,
        fingerprint: "",
        error: safeError(err),
      });
    }
  }
  if (input.includeUnauthenticated === true) {
    try {
      const resp = await send({ ...target, raw: input.raw });
      observations.push({
        label: "Unauthenticated",
        status: resp.status,
        length: utf8Length(resp.body),
        fingerprint: bodyFingerprint(resp.body),
      });
    } catch (err) {
      observations.push({
        label: "Unauthenticated",
        status: 0,
        length: 0,
        fingerprint: "",
        error: safeError(err),
      });
    }
  }
  const rows = compareMatrix(observations);
  const flagged = rows.filter((r) => r.verdict === "same").length;
  const message =
    observations.length === 0
      ? "Select at least one identity to compare."
      : flagged > 0
        ? `${String(flagged)} response${flagged === 1 ? "" : "s"} identical across identities — review for broken access control.`
        : "No identical responses across identities.";
  return { rows, message };
}

export type API = DefineAPI<{
  getConfig: typeof getConfig;
  saveConfig: typeof saveConfig;
  getRuntime: typeof getRuntime;
  getInjectionLog: typeof getInjectionLog;
  testRun: typeof testRun;
  scanHistory: typeof scanHistory;
  discover: typeof discover;
  runAccessMatrix: typeof runAccessMatrix;
}>;

export type BackendEvents = Record<string, never>;

export function init(sdk: SDK<API>) {
  sdk.api.register("getConfig", getConfig);
  sdk.api.register("saveConfig", saveConfig);
  sdk.api.register("getRuntime", getRuntime);
  sdk.api.register("getInjectionLog", getInjectionLog);
  sdk.api.register("testRun", testRun);
  sdk.api.register("scanHistory", scanHistory);
  sdk.api.register("discover", discover);
  sdk.api.register("runAccessMatrix", runAccessMatrix);

  // The only hook that may modify a request before it is sent. It fires for a
  // host only when the user has mapped TokenSwap to it in Upstream Plugins.
  sdk.events.onUpstream(async (sdk, request) => {
    // Any failure here passes the request through unchanged rather than break
    // it: a resolve error, or an injection throw on a malformed request. The
    // spec is taken up front because a RequestSpecRaw exposes the host but not
    // the method/path the per-request filter needs — the spec does.
    try {
      const spec = request.toSpec();
      const profile = profileForRequest(
        spec.getHost(),
        spec.getMethod(),
        spec.getPath(),
      );
      if (!profile) return undefined;
      // A request matched: the host is mapped and traffic is flowing.
      activityOf(profile.id).seen = true;

      const resolved = await resolveVars(sdk, profile);
      // No token right now (a login failed and is cooling down, or the breaker
      // has tripped): pass the request through untouched rather than inject an
      // empty value.
      if (resolved === undefined) return undefined;
      // Merge the freshest live-captured values over the obtained ones, so a
      // per-request CSRF / nonce scraped from a recent response wins.
      const vars = { ...resolved.vars, ...(live.get(profile.id) ?? {}) };

      for (const target of profile.replace) {
        const value = substituteVars(target.format, vars);
        if (target.location === "header") {
          if (isCookieMerge(target)) {
            const current = spec.getHeader(target.name)?.[0] ?? "";
            spec.setHeader(
              target.name,
              headerSafe(upsertCookie(current, value)),
            );
          } else {
            spec.setHeader(target.name, headerSafe(value));
          }
        } else if (target.location === "query") {
          spec.setQuery(upsertQuery(spec.getQuery(), target.name, value));
        } else if (target.location === "wsse") {
          const body = spec.getBody()?.toText() ?? "";
          spec.setBody(new Body(injectWsse(body, value, target.name)));
        } else {
          const body = spec.getBody()?.toText() ?? "";
          const next =
            target.location === "form"
              ? upsertForm(body, target.name, value)
              : setJsonField(body, target.name, value);
          spec.setBody(new Body(next));
        }
      }
      // Session replay: merge the login's cookies for this host into the Cookie
      // header (SAML / SSO / form sessions, where the token is a set of cookies).
      if (profile.replaySessionCookies === true) {
        const cookies = cookieHeaderFor(resolved.jar, spec.getHost());
        if (cookies !== "") {
          const current = spec.getHeader("Cookie")?.[0] ?? "";
          spec.setHeader("Cookie", headerSafe(upsertCookie(current, cookies)));
        }
      }
      // Record the injection for the activity log (where/when, never a value).
      const a = activityOf(profile.id);
      a.injectedCount += 1;
      a.lastInjectedAt = Date.now();
      injectionLog.unshift({
        profileId: profile.id,
        method: spec.getMethod(),
        path: spec.getPath(),
        at: a.lastInjectedAt,
      });
      if (injectionLog.length > INJECTION_LOG_MAX)
        injectionLog.length = INJECTION_LOG_MAX;
      return spec;
    } catch (err) {
      // Never echo the raw error: it can embed the request or a captured token.
      sdk.console.log(`TokenSwap: injection skipped (${safeError(err)})`);
      return undefined;
    }
  });

  // When a profile opts in, a response that signals the token is no longer
  // valid drops the cached token so the next request obtains a fresh one:
  // a 401/403, or a body matching the profile's regex (for APIs that soft-fail
  // with a 200). Read-only: it cannot change traffic.
  sdk.events.onInterceptResponse((_sdk, request, response) => {
    try {
      // Live captures: scrape configured values from any in-scope response and
      // keep the freshest, to inject into later requests (per-page CSRF/nonce).
      scrapeLive(request.getHost(), response);
      // Use the same per-request filter as injection: a response on a path we
      // never inject into must not drop a token (e.g. a 401 on a public route).
      const profile = profileForRequest(
        request.getHost(),
        request.getMethod(),
        request.getPath(),
      );
      if (!profile) return;
      const { refresh } = profile;
      const hasBodyRule =
        refresh.invalidWhen !== undefined && refresh.invalidWhen !== "";
      const hasStatusRule =
        Array.isArray(refresh.statusCodes) && refresh.statusCodes.length > 0;
      if (
        refresh.onUnauthorized !== true &&
        refresh.onAuthenticate !== true &&
        !hasStatusRule &&
        !hasBodyRule
      )
        return;
      // Only decode the body when a body rule is set, skip obviously-binary
      // responses, and cap the scanned length — a body match is not free and the
      // regex is user-supplied.
      const body =
        hasBodyRule && likelyText(response)
          ? (response.getBody()?.toText() ?? "").slice(0, BODY_SCAN_LIMIT)
          : "";
      const authenticate = response.getHeader("www-authenticate")?.[0] ?? "";
      if (
        shouldInvalidate(refresh, {
          code: response.getCode(),
          body,
          authenticate,
        })
      ) {
        // The token looks no longer valid: drop it so the next request obtains a
        // fresh one. This is only the refresh feature — it makes no anti-lockout
        // decision, because this hook cannot tell whether the response was for a
        // request that carried our token (it sees the pre-injection request) and
        // a non-rejecting response does not prove the token works (we inject into
        // every matching request, auth-relevant or not). All anti-lockout bounds
        // live on the obtain side (the failed-login breaker and the obtain
        // ceiling), which count logins, not responses.
        cache.delete(profile.id);
      }
    } catch {
      // Read-only hook: never let an odd response disrupt anything.
    }
  });
}
