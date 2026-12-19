import type { DefineAPI, SDK } from "caido:plugin";
import { Body, RequestSpec } from "caido:utils";
import {
  applyTargets,
  type Config,
  type DetectedFlow,
  detectFlows,
  emptyConfig,
  headerSafe,
  type HistoryExchange,
  hostMatches,
  isCookieMerge,
  parseResponse,
  type Profile,
  type ProfileRuntime,
  referencedVars,
  runSequence,
  type Send,
  setJsonField,
  shouldInvalidate,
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

/** Captured variables per profile, with when they were obtained and whether a
 * request carrying this token has since drawn a non-rejecting response (so it
 * is confirmed to work, and a later rejection is a normal expiry, not a strike). */
interface Cached {
  vars: Record<string, string>;
  at: number;
  good?: boolean;
}
const cache = new Map<string, Cached>();

/** In-flight logins, so concurrent requests share one token obtain. */
const inflight = new Map<string, Promise<Record<string, string>>>();

/** Live-injection state per profile, surfaced to the UI (never a secret). */
const runtime = new Map<string, ProfileRuntime>();
function stateOf(id: string): ProfileRuntime {
  let r = runtime.get(id);
  if (!r) {
    r = { count: 0 };
    runtime.set(id, r);
  }
  return r;
}

/** Recent obtain times per profile (epoch ms), for the rate cap below. */
const obtainTimes = new Map<string, number[]>();

/** Clear a profile's failure state: a token is working (reused from cache after
 * surviving, or a login just succeeded cleanly). Resets the backoff/breaker. */
function markWorking(id: string): void {
  const r = runtime.get(id);
  if (r === undefined) return;
  r.failures = 0;
  r.failedAt = undefined;
  r.lastError = undefined;
}

/** The base backoff after one failure; it doubles per consecutive failure. */
const BASE_COOLDOWN_MS = 10_000;

/** The longest the backoff grows to between attempts. */
const MAX_COOLDOWN_MS = 5 * 60_000;

/** Circuit breaker: after this many consecutive failures, stop obtaining
 * entirely (pass requests through un-injected) until the config is re-saved.
 * This is the anti-lockout guard — a broken login cannot keep attempting and
 * get the user's own account locked out. Kept below common lockout thresholds
 * (often 5); healthy operation resets the count (see `markWorking`), so only a
 * genuinely broken login reaches it. */
const MAX_CONSECUTIVE_FAILURES = 3;

/** The backoff for `failures` consecutive failures: exponential, capped. */
function cooldownFor(failures: number): number {
  if (failures <= 0) return 0;
  return Math.min(BASE_COOLDOWN_MS * 2 ** (failures - 1), MAX_COOLDOWN_MS);
}

/** Has the circuit breaker tripped at this failure count? */
function brokeOff(failures: number): boolean {
  return failures >= MAX_CONSECUTIVE_FAILURES;
}

/** The status message shown once the breaker has tripped. */
function breakerMessage(failures: number): string {
  return `stopped after ${String(failures)} failed logins to avoid locking the account; fix the login and Save to retry`;
}

/** A fixed, non-sensitive message for a login error. Never echoes the raw error
 * text, which can embed the login request (credentials) or response (token). */
function safeError(err: unknown): string {
  const m = err instanceof Error ? err.message : String(err);
  if (m.includes("captured no value"))
    return "the login ran but captured no token";
  if (m.includes("timed out")) return "the login request timed out";
  return "the login request failed";
}

/** The window the obtain-rate cap looks back over. */
const OBTAIN_WINDOW_MS = 10_000;

/** More obtains than this within `OBTAIN_WINDOW_MS` means the token never
 * sticks — bad credentials, or an on-401/invalidWhen rule that matches healthy
 * responses — so back off instead of running a login per request. A working
 * profile obtains rarely (a cached token is reused until it is invalidated, and
 * the interval is clamped to >= 1 minute), so this never trips in normal use. */
const MAX_OBTAINS_PER_WINDOW = 3;

/** A login step that takes longer than this is treated as a failure, so a hung
 * auth server falls into the backoff instead of wedging every request for the
 * profile on a promise that never settles. */
const LOGIN_TIMEOUT_MS = 30_000;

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
  // Require every referenced variable, not just one: a partial capture would
  // inject an empty value, get rejected, and feed the re-obtain loop.
  for (const n of names) if ((vars[n] ?? "") === "") return false;
  return true;
}

const MASK = "\u2022".repeat(8);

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

/** Obtain a token once, sharing a single login across concurrent callers, and
 * record success/failure for the status line. Throws if the login fails or
 * captures nothing the replacements use. */
async function obtain(
  sdk: SDK,
  profile: Profile,
): Promise<Record<string, string>> {
  const existing = inflight.get(profile.id);
  if (existing) return existing;
  const run = (async () => {
    const vars = await runSequence(profile, makeSend(sdk));
    if (!capturedEnough(profile, vars)) {
      throw new Error("the login ran but captured no value for a replacement");
    }
    return vars;
  })();
  inflight.set(profile.id, run);
  try {
    const vars = await run;
    const now = Date.now();
    cache.set(profile.id, { vars, at: now });
    const s = stateOf(profile.id);
    s.obtainedAt = now;
    s.count += 1;
    // Rate cap: if this profile has obtained too many times in a short window,
    // the token is not sticking (bad credentials, or a rule that invalidates
    // healthy responses). Treat it as a failure so the backoff/breaker apply,
    // so a scan can't drive a login per request.
    const recent = (obtainTimes.get(profile.id) ?? []).filter(
      (t) => now - t < OBTAIN_WINDOW_MS,
    );
    recent.push(now);
    obtainTimes.set(profile.id, recent);
    if (recent.length >= MAX_OBTAINS_PER_WINDOW) {
      s.failedAt = now;
      s.failures = (s.failures ?? 0) + 1;
      s.lastError = brokeOff(s.failures)
        ? breakerMessage(s.failures)
        : "the token keeps being rejected right after it is obtained; check the login and the invalidWhen / 401 rule";
      obtainTimes.set(profile.id, []);
    } else {
      // A fresh token is cached, but obtaining one is NOT proof it works, so do
      // not reset `failures` here — otherwise a token that is obtained then
      // immediately rejected over and over would never reach the breaker. The
      // count is cleared only when a request that actually carried this token
      // draws a non-rejecting response (see `markWorking` in the response hook).
      // Just clear the cooldown so this new token gets used.
      s.failedAt = undefined;
    }
    return vars;
  } catch (err) {
    const s = stateOf(profile.id);
    s.failedAt = Date.now();
    s.failures = (s.failures ?? 0) + 1;
    s.lastError = brokeOff(s.failures)
      ? breakerMessage(s.failures)
      : safeError(err);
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
): Promise<Record<string, string> | undefined> {
  const hit = cache.get(profile.id);
  if (hit) {
    if (profile.refresh.mode === "missing") return hit.vars;
    // Guard against a 0, negative, or NaN interval (a cleared field), which
    // would make the cache never look fresh and re-obtain on every request.
    const mins = profile.refresh.minutes;
    const ms =
      (typeof mins === "number" && Number.isFinite(mins) && mins >= 1
        ? mins
        : 50) * 60_000;
    if (Date.now() - hit.at < ms) return hit.vars;
  }
  const s = runtime.get(profile.id);
  const failures = s?.failures ?? 0;
  // Circuit breaker: after too many consecutive failures, stop obtaining
  // entirely until the config is re-saved. This is the anti-lockout guard — a
  // broken login never keeps attempting and locking the user's own account.
  if (failures >= MAX_CONSECUTIVE_FAILURES && !inflight.has(profile.id)) {
    return undefined;
  }
  // Otherwise honour the exponential backoff since the last failure.
  if (
    s?.failedAt !== undefined &&
    Date.now() - s.failedAt < cooldownFor(failures) &&
    !inflight.has(profile.id)
  ) {
    return undefined;
  }
  return obtain(sdk, profile);
}

function profileForHost(host: string): Profile | undefined {
  return config.profiles.find(
    (p) => p.replace.length > 0 && hostMatches(p.hosts, host),
  );
}

function getConfig(_sdk: SDK): Config {
  return config;
}

/** Forget everything tracked for one profile (cache, runtime, backoff/breaker,
 * in-flight login, rate-cap history). */
function resetProfileState(id: string): void {
  cache.delete(id);
  runtime.delete(id);
  inflight.delete(id);
  obtainTimes.delete(id);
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
    ...runtime.keys(),
    ...obtainTimes.keys(),
    ...inflight.keys(),
  ])) {
    if (!nextIds.has(id)) resetProfileState(id);
  }
  config = next;
}

/** The live-injection state per profile id, for the UI status line. */
function getRuntime(_sdk: SDK): Record<string, ProfileRuntime> {
  const out: Record<string, ProfileRuntime> = {};
  for (const [id, s] of runtime) {
    out[id] = {
      count: s.count,
      obtainedAt: s.obtainedAt,
      failedAt: s.failedAt,
      failures: s.failures,
      lastError: s.lastError,
    };
  }
  return out;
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
    const vars = await runSequence(profile, makeSend(sdk));
    const s = stateOf(profile.id);
    s.obtainedAt = Date.now();
    s.count += 1;
    // A manual Test run reports what it captured; it must NOT touch the live
    // cache or clear a tripped breaker / the failure count. Writing the live
    // cache here would let a one-off successful test silently re-enable a login
    // that keeps getting rejected in live traffic (the breaker is bypassed
    // because a cache hit is served before the breaker check). Recovery from a
    // tripped breaker happens by fixing the profile and Saving.
    const shown: Record<string, string> = {};
    const variables = Object.entries(vars).map(([name, value]) => {
      shown[name] = reveal ? value : MASK;
      return reveal ? { name, masked: MASK, value } : { name, masked: MASK };
    });
    const host = profile.hosts[0]?.replace(/^\*\./, "api.") ?? "api.shop.test";
    const sample = `GET /api/example HTTP/1.1\r\nHost: ${host}\r\n\r\n`;
    const preview = applyTargets(sample, profile.replace, shown);
    const count = variables.length;
    // Warn about replacements whose referenced value came back empty.
    const empty = new Set<string>();
    for (const t of profile.replace)
      for (const n of referencedVars(t.format))
        if ((vars[n] ?? "") === "") empty.add(n);
    const warnings: string[] = [];
    if (empty.size > 0) {
      warnings.push(
        `No value was captured for ${[...empty].join(", ")}, so that replacement will be empty.`,
      );
    }
    return {
      ok: count > 0 && empty.size === 0,
      message:
        count > 0
          ? `Obtained ${count} value${count === 1 ? "" : "s"}.`
          : "The sequence ran but no rule matched.",
      variables,
      preview,
      warnings,
    };
  } catch (err) {
    const s = stateOf(profile.id);
    s.failedAt = Date.now();
    s.failures = (s.failures ?? 0) + 1;
    s.lastError = brokeOff(s.failures)
      ? breakerMessage(s.failures)
      : safeError(err);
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

export type API = DefineAPI<{
  getConfig: typeof getConfig;
  saveConfig: typeof saveConfig;
  getRuntime: typeof getRuntime;
  testRun: typeof testRun;
  scanHistory: typeof scanHistory;
}>;

export type BackendEvents = Record<string, never>;

export function init(sdk: SDK<API>) {
  sdk.api.register("getConfig", getConfig);
  sdk.api.register("saveConfig", saveConfig);
  sdk.api.register("getRuntime", getRuntime);
  sdk.api.register("testRun", testRun);
  sdk.api.register("scanHistory", scanHistory);

  // The only hook that may modify a request before it is sent. It fires for a
  // host only when the user has mapped TokenSwap to it in Upstream Plugins.
  sdk.events.onUpstream(async (sdk, request) => {
    const profile = profileForHost(request.getHost());
    if (!profile) return undefined;

    // Any failure here passes the request through unchanged rather than break
    // it: a resolve error, or an injection throw on a malformed request.
    try {
      const vars = await resolveVars(sdk, profile);
      // No token right now (a login failed and is cooling down, or the breaker
      // has tripped): pass the request through untouched rather than inject an
      // empty value.
      if (vars === undefined) return undefined;

      const spec = request.toSpec();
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
        } else {
          const body = spec.getBody()?.toText() ?? "";
          const next =
            target.location === "form"
              ? upsertForm(body, target.name, value)
              : setJsonField(body, target.name, value);
          spec.setBody(new Body(next));
        }
      }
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
      const profile = profileForHost(request.getHost());
      if (!profile) return;
      const { refresh } = profile;
      const hasBodyRule =
        refresh.invalidWhen !== undefined && refresh.invalidWhen !== "";
      if (refresh.onUnauthorized !== true && !hasBodyRule) return;
      // React only while this profile has a cached token. That is the
      // correlation: whenever a token is cached, `resolveVars` returns it before
      // the backoff/breaker checks, so every request to this host is injected
      // and every response here is for one of our injected requests. When the
      // cache is empty (backoff or a tripped breaker), nothing was injected, so
      // a response here is unrelated traffic and must be ignored — otherwise a
      // passing response could wrongly clear a tripped breaker. (We cannot read
      // our injected value back here: this hook sees the pre-injection request.)
      const hit = cache.get(profile.id);
      if (hit === undefined) return;
      // Only decode the body when a body rule is set, skip obviously-binary
      // responses, and cap the scanned length — a body match is not free and the
      // regex is user-supplied.
      const body =
        hasBodyRule && likelyText(response)
          ? (response.getBody()?.toText() ?? "").slice(0, BODY_SCAN_LIMIT)
          : "";
      if (shouldInvalidate(refresh, { code: response.getCode(), body })) {
        // Our injected token was rejected. If it had never yet drawn a good
        // response, it is not sticking — a genuinely broken token, or an on-401
        // / invalidWhen rule matching healthy responses. Count it toward the
        // breaker, regardless of how long the rejection took to arrive or how
        // sparse the traffic is, so the profile backs off and eventually stops
        // instead of re-obtaining forever. A token that had worked before is
        // only expiring now — that is not a strike.
        if (hit.good !== true) {
          const s = stateOf(profile.id);
          s.failedAt = Date.now();
          s.failures = (s.failures ?? 0) + 1;
          s.lastError = brokeOff(s.failures)
            ? breakerMessage(s.failures)
            : "the token was rejected right after it was obtained; check the login and the invalidWhen / 401 rule";
        }
        // Drop the token; the next request obtains a fresh one (unless the
        // backoff or breaker above now holds it off).
        cache.delete(profile.id);
      } else {
        // Our injected token drew a non-rejecting response: it works. Mark it so
        // a later expiry is not mistaken for a broken login, and clear the
        // failure count — this is the real proof-of-working signal.
        hit.good = true;
        markWorking(profile.id);
      }
    } catch {
      // Read-only hook: never let an odd response disrupt anything.
    }
  });
}
