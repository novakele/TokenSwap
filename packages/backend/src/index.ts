import type { DefineAPI, SDK } from "caido:plugin";
import { Body, RequestSpec } from "caido:utils";
import {
  applyTargets,
  type Config,
  type DetectedFlow,
  detectFlows,
  emptyConfig,
  type HistoryExchange,
  parseResponse,
  type Profile,
  runSequence,
  type Send,
  setJsonField,
  shouldInvalidate,
  substituteVars,
  type TestRunResult,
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
    const sent = await sdk.requests.send(spec, { plugins: false, save: false });
    return parseResponse(sent.response.getRaw().toText());
  };
}

/** Return cached variables when still valid, otherwise run the sequence. */
async function resolveVars(
  sdk: SDK,
  profile: Profile,
): Promise<Record<string, string>> {
  const hit = cache.get(profile.id);
  if (hit) {
    if (profile.refresh.mode === "missing") return hit.vars;
    const ms = (profile.refresh.minutes ?? 50) * 60_000;
    if (Date.now() - hit.at < ms) return hit.vars;
  }
  const vars = await runSequence(profile, makeSend(sdk));
  cache.set(profile.id, { vars, at: Date.now() });
  return vars;
}

function profileForHost(host: string): Profile | undefined {
  return config.profiles.find(
    (p) => p.replace.length > 0 && p.hosts.includes(host),
  );
}

function getConfig(_sdk: SDK): Config {
  return config;
}

function saveConfig(_sdk: SDK, next: Config): void {
  config = next;
  cache.clear();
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
    };
  }
  try {
    const vars = await runSequence(profile, makeSend(sdk));
    cache.set(profile.id, { vars, at: Date.now() });
    const shown: Record<string, string> = {};
    const variables = Object.entries(vars).map(([name, value]) => {
      shown[name] = reveal ? value : MASK;
      return reveal ? { name, masked: MASK, value } : { name, masked: MASK };
    });
    const host = profile.hosts[0] ?? "api.shop.test";
    const sample = `GET /api/example HTTP/1.1\r\nHost: ${host}\r\n\r\n`;
    const preview = applyTargets(sample, profile.replace, shown);
    const count = variables.length;
    return {
      ok: count > 0,
      message:
        count > 0
          ? `Obtained ${count} value${count === 1 ? "" : "s"}.`
          : "The sequence ran but no rule matched.",
      variables,
      preview,
    };
  } catch (err) {
    return {
      ok: false,
      message: `Could not obtain a token: ${String(err)}`,
      variables: [],
      preview: "",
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
  testRun: typeof testRun;
  scanHistory: typeof scanHistory;
}>;

export type BackendEvents = Record<string, never>;

export function init(sdk: SDK<API>) {
  sdk.api.register("getConfig", getConfig);
  sdk.api.register("saveConfig", saveConfig);
  sdk.api.register("testRun", testRun);
  sdk.api.register("scanHistory", scanHistory);

  // The only hook that may modify a request before it is sent. It fires for a
  // host only when the user has mapped TokenSwap to it in Upstream Plugins.
  sdk.events.onUpstream(async (sdk, request) => {
    const profile = profileForHost(request.getHost());
    if (!profile) return undefined;

    let vars: Record<string, string>;
    try {
      vars = await resolveVars(sdk, profile);
    } catch (err) {
      sdk.console.log(`TokenSwap: ${String(err)}`);
      return undefined;
    }

    const spec = request.toSpec();
    for (const target of profile.replace) {
      const value = substituteVars(target.format, vars);
      if (target.location === "header") {
        spec.setHeader(target.name, value);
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
    // Only decode the body when a body rule is set — it is not free.
    const body = hasBodyRule ? (response.getBody()?.toText() ?? "") : "";
    if (shouldInvalidate(refresh, { code: response.getCode(), body })) {
      cache.delete(profile.id);
    }
  });
}
