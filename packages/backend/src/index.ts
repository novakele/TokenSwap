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

/** Captured variables per profile, with when they were obtained. */
interface Cached {
  vars: Record<string, string>;
  at: number;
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

/** Recent obtain times per profile (epoch ms), for the obtain-rate ceilings. */
const obtainTimes = new Map<string, number[]>();

/** Profiles stopped by the hard obtain ceiling (a login storm), until the
 * config is re-saved. A latch, so a storm cannot quietly resume on its own. */
const stormStopped = new Set<string>();

/** The base backoff after one failure; it doubles per consecutive failure. */
const BASE_COOLDOWN_MS = 10_000;

/** The longest the backoff grows to between attempts. */
const MAX_COOLDOWN_MS = 5 * 60_000;

/** Circuit breaker for FAILED logins (the login throws, captures nothing, or
 * hangs): after this many in a row, stop obtaining until the config is re-saved.
 * This is the primary anti-lockout guard — wrong credentials cannot keep
 * attempting and lock the user's own account. Kept below common lockout
 * thresholds (often 5). A login that SUCCEEDS proves the credentials are valid,
 * so it resets this count (sound: success here means the login itself worked;
 * a token that is then rejected downstream is handled by the obtain ceiling,
 * not this counter). */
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

/** The status message once the hard obtain ceiling has stopped the profile. */
function stormMessage(): string {
  return "stopped after too many logins in a short time to avoid locking the account; the token is not sticking — check the login and the invalidWhen / 401 rule, then Save to retry";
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

/** The hard ceiling on logins (obtains) themselves — the sound anti-lockout
 * guarantee for a token that logs in fine but is then rejected downstream (a
 * broken token, or an over-broad invalidWhen/401 rule), which re-obtains on
 * every rejection. Counting the logins is the only sound bound: no response can
 * prove a token "works", because we inject into every matching request whether
 * or not it needs auth, so a public 200 would otherwise defuse the guard. A
 * working profile obtains rarely (a cached token is reused until invalidated;
 * the interval is clamped to >= 1 minute), so neither window trips in normal
 * use. Hitting either stops the profile (a latch) until the config is re-saved.
 * Burst catches a fast storm; the long window catches a slow, steady one. */
const OBTAIN_WINDOW_MS = 10_000;
const MAX_OBTAINS_PER_WINDOW = 5;
const OBTAIN_LONG_WINDOW_MS = 10 * 60_000;
const MAX_OBTAINS_PER_LONG_WINDOW = 20;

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
    // The login itself succeeded, so the credentials are valid: clear the
    // failed-login count and backoff. (A token that is then rejected downstream
    // is a successful login; it does not count here — the obtain ceiling below
    // is what bounds that.)
    s.failedAt = undefined;
    s.failures = 0;
    s.lastError = undefined;
    // Hard obtain ceiling: record this login and, if the profile has logged in
    // too many times in a short burst or over a long window, latch it stopped.
    // This is the sound anti-lockout guard for a token that keeps being rejected
    // right after it is obtained (a broken token, or an over-broad
    // invalidWhen / 401 rule) and so re-obtains on every rejection.
    const recent = (obtainTimes.get(profile.id) ?? []).filter(
      (t) => now - t < OBTAIN_LONG_WINDOW_MS,
    );
    recent.push(now);
    obtainTimes.set(profile.id, recent);
    const inBurst = recent.filter((t) => now - t < OBTAIN_WINDOW_MS).length;
    if (
      inBurst >= MAX_OBTAINS_PER_WINDOW ||
      recent.length >= MAX_OBTAINS_PER_LONG_WINDOW
    ) {
      stormStopped.add(profile.id);
      s.failedAt = now;
      s.lastError = stormMessage();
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
    // Stale (interval elapsed): drop it so we do not pass a request through
    // un-injected while a token is still cached — the response hook keys off
    // "a token is cached" to tell our traffic from unrelated traffic.
    cache.delete(profile.id);
  }
  // Hard obtain ceiling tripped: a login storm was stopped; do not obtain again
  // until the config is re-saved (anti-lockout — see `obtain`).
  if (stormStopped.has(profile.id) && !inflight.has(profile.id)) {
    return undefined;
  }
  const s = runtime.get(profile.id);
  const failures = s?.failures ?? 0;
  // Circuit breaker: after too many consecutive FAILED logins, stop obtaining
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
 * in-flight login, obtain history, storm latch). */
function resetProfileState(id: string): void {
  cache.delete(id);
  runtime.delete(id);
  inflight.delete(id);
  obtainTimes.delete(id);
  stormStopped.delete(id);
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
    ...stormStopped,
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
      // Only decode the body when a body rule is set, skip obviously-binary
      // responses, and cap the scanned length — a body match is not free and the
      // regex is user-supplied.
      const body =
        hasBodyRule && likelyText(response)
          ? (response.getBody()?.toText() ?? "").slice(0, BODY_SCAN_LIMIT)
          : "";
      if (shouldInvalidate(refresh, { code: response.getCode(), body })) {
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
