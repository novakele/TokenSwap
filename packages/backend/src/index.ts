import type { DefineAPI, SDK } from "caido:plugin";
import { Body, RequestSpec } from "caido:utils";
import {
  applyTargets,
  type Config,
  type DetectedFlow,
  detectFlows,
  emptyConfig,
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

/** Live-injection state per profile. The UI-visible part is `ProfileRuntime`;
 * `rejects` is backend-only and not surfaced. Never holds a secret. */
interface RuntimeState extends ProfileRuntime {
  /** Consecutive invalidations of a token that was obtained moments ago. */
  rejects: number;
}
const runtime = new Map<string, RuntimeState>();
function stateOf(id: string): RuntimeState {
  let r = runtime.get(id);
  if (!r) {
    r = { count: 0, rejects: 0 };
    runtime.set(id, r);
  }
  return r;
}

/** After a failed obtain, wait this long before trying again, to avoid a storm
 * when the credentials are wrong or the auth server is down. */
const FAIL_COOLDOWN_MS = 10_000;

/** A token invalidated within this long of being obtained never really worked,
 * so a run of invalidations this fast means the token is bad, not expired. */
const REOBTAIN_WINDOW_MS = 5_000;

/** After this many back-to-back fast invalidations, stop re-obtaining and back
 * off, so a persistently-rejected token (bad credentials, or an over-broad
 * invalidWhen regex that matches healthy responses) can't drive a login per
 * request. */
const MAX_IMMEDIATE_REJECTS = 3;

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
  if (names.size === 0) return true;
  for (const n of names) if ((vars[n] ?? "") !== "") return true;
  return false;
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
    cache.set(profile.id, { vars, at: Date.now() });
    const s = stateOf(profile.id);
    s.obtainedAt = Date.now();
    s.count += 1;
    s.failedAt = undefined;
    s.lastError = undefined;
    s.rejects = 0;
    return vars;
  } catch (err) {
    const s = stateOf(profile.id);
    s.failedAt = Date.now();
    s.lastError = String(err);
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
  if (
    s?.failedAt !== undefined &&
    Date.now() - s.failedAt < FAIL_COOLDOWN_MS &&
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

function saveConfig(_sdk: SDK, next: Config): void {
  config = next;
  cache.clear();
  runtime.clear();
  inflight.clear();
}

/** The live-injection state per profile id, for the UI status line. */
function getRuntime(_sdk: SDK): Record<string, ProfileRuntime> {
  const out: Record<string, ProfileRuntime> = {};
  for (const [id, s] of runtime) {
    out[id] = {
      count: s.count,
      obtainedAt: s.obtainedAt,
      failedAt: s.failedAt,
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
    cache.set(profile.id, { vars, at: Date.now() });
    const s = stateOf(profile.id);
    s.obtainedAt = Date.now();
    s.count += 1;
    s.failedAt = undefined;
    s.lastError = undefined;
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
    s.lastError = String(err);
    return {
      ok: false,
      message: `Could not obtain a token: ${String(err)}`,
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

    let vars: Record<string, string> | undefined;
    try {
      vars = await resolveVars(sdk, profile);
    } catch (err) {
      sdk.console.log(`TokenSwap: ${String(err)}`);
      return undefined;
    }
    // No token right now (a recent login failed and is cooling down): pass the
    // request through untouched rather than inject an empty value.
    if (vars === undefined) return undefined;

    const spec = request.toSpec();
    for (const target of profile.replace) {
      const value = substituteVars(target.format, vars);
      if (target.location === "header") {
        if (isCookieMerge(target)) {
          const current = spec.getHeader(target.name)?.[0] ?? "";
          spec.setHeader(target.name, upsertCookie(current, value));
        } else {
          spec.setHeader(target.name, value);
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
  });

  // When a profile opts in, a response that signals the token is no longer
  // valid drops the cached token so the next request obtains a fresh one:
  // a 401/403, or a body matching the profile's regex (for APIs that soft-fail
  // with a 200). Read-only: it cannot change traffic.
  sdk.events.onInterceptResponse((_sdk, request, response) => {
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
    const s = stateOf(profile.id);
    if (!shouldInvalidate(refresh, { code: response.getCode(), body })) {
      // The token is working; forget any recent run of rejections.
      s.rejects = 0;
      return;
    }
    cache.delete(profile.id);
    // A token invalidated moments after it was obtained never really worked.
    // Count those back-to-back; after a few, back off (set failedAt so
    // resolveVars cools down and passes requests through un-injected) instead
    // of re-logging in on every request. A token that worked for a while and
    // only now expired has an old obtainedAt, so it re-obtains normally.
    const young =
      s.obtainedAt !== undefined &&
      Date.now() - s.obtainedAt < REOBTAIN_WINDOW_MS;
    if (!young) {
      s.rejects = 0;
      return;
    }
    s.rejects += 1;
    if (s.rejects >= MAX_IMMEDIATE_REJECTS) {
      s.failedAt = Date.now();
      s.lastError =
        "the token was rejected right after it was obtained, repeatedly; check the login and the invalidWhen rule";
      s.rejects = 0;
    }
  });
}
