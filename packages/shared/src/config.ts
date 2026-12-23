import {
  type Config,
  emptyConfig,
  type ExtractionRule,
  type Profile,
  type ReplaceTarget,
  type SequenceStep,
} from "./types";

/** Current export-file format. Bumped only if the shape changes. */
const EXPORT_VERSION = 1;

interface ExportFile {
  format: "tokenswap";
  version: number;
  profiles: Profile[];
}

/** Serialise the whole config to a stable, pretty JSON export file. */
export function serializeConfig(config: Config): string {
  const file: ExportFile = {
    format: "tokenswap",
    version: EXPORT_VERSION,
    profiles: config.profiles,
  };
  return JSON.stringify(file, null, 2);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown, what: string): string {
  if (typeof value !== "string") throw new Error(`${what} must be a string.`);
  return value;
}

function asStringArray(value: unknown, what: string): string[] {
  if (!Array.isArray(value) || value.some((v) => typeof v !== "string")) {
    throw new Error(`${what} must be an array of strings.`);
  }
  return value as string[];
}

function coerceStep(value: unknown, where: string): SequenceStep {
  if (!isObject(value)) throw new Error(`${where} must be an object.`);
  return {
    id: asString(value.id, `${where}.id`),
    name: asString(value.name, `${where}.name`),
    host: asString(value.host, `${where}.host`),
    port: typeof value.port === "number" ? value.port : 443,
    tls: value.tls !== false,
    raw: asString(value.raw, `${where}.raw`),
  };
}

function coerceRule(value: unknown, where: string): ExtractionRule {
  if (!isObject(value)) throw new Error(`${where} must be an object.`);
  const method = value.method;
  if (
    method !== "regex" &&
    method !== "json" &&
    method !== "header" &&
    method !== "soap"
  ) {
    throw new Error(`${where}.method must be regex, json, header or soap.`);
  }
  const from = value.from === "headers" ? "headers" : "body";
  const rule: ExtractionRule = {
    id: asString(value.id, `${where}.id`),
    name: asString(value.name, `${where}.name`),
    method,
    pattern: asString(value.pattern, `${where}.pattern`),
    from,
  };
  if (typeof value.step === "number") rule.step = value.step;
  return rule;
}

function coerceTarget(value: unknown, where: string): ReplaceTarget {
  if (!isObject(value)) throw new Error(`${where} must be an object.`);
  const location = value.location;
  if (
    location !== "header" &&
    location !== "body" &&
    location !== "query" &&
    location !== "form" &&
    location !== "wsse"
  ) {
    throw new Error(
      `${where}.location must be header, body, query, form or wsse.`,
    );
  }
  const name = asString(value.name, `${where}.name`);
  const target: ReplaceTarget = {
    location,
    // Strip CR/LF from a header name at the import/push boundary: an injected
    // or hand-edited profile could otherwise smuggle extra header lines into
    // every authenticated request.
    name: location === "header" ? name.replace(/[\r\n]/g, "") : name,
    format: asString(value.format, `${where}.format`),
  };
  if (value.merge === true) target.merge = true;
  return target;
}

function coerceProfile(value: unknown, i: number): Profile {
  const where = `profiles[${i}]`;
  if (!isObject(value)) throw new Error(`${where} must be an object.`);
  const refreshRaw = isObject(value.refresh) ? value.refresh : {};
  const mode = refreshRaw.mode === "interval" ? "interval" : "missing";
  const refresh: Profile["refresh"] = { mode };
  // Clamp to at least a minute: a 0, negative, or NaN interval would make the
  // cache never look fresh and re-obtain a token on every request.
  if (
    typeof refreshRaw.minutes === "number" &&
    Number.isFinite(refreshRaw.minutes)
  )
    refresh.minutes = Math.max(1, refreshRaw.minutes);
  if (refreshRaw.onUnauthorized === true) refresh.onUnauthorized = true;
  if (refreshRaw.onAuthenticate === true) refresh.onAuthenticate = true;
  if (Array.isArray(refreshRaw.statusCodes)) {
    // Keep only sane, whole HTTP status codes; drop duplicates and junk.
    const codes = [
      ...new Set(
        refreshRaw.statusCodes.filter(
          (c): c is number =>
            typeof c === "number" &&
            Number.isInteger(c) &&
            c >= 100 &&
            c <= 599,
        ),
      ),
    ];
    if (codes.length > 0) refresh.statusCodes = codes;
  }
  if (
    typeof refreshRaw.invalidWhen === "string" &&
    refreshRaw.invalidWhen !== ""
  )
    refresh.invalidWhen = refreshRaw.invalidWhen;
  if (refreshRaw.proactiveJwt === true) refresh.proactiveJwt = true;
  if (
    typeof refreshRaw.jwtSkewSeconds === "number" &&
    Number.isFinite(refreshRaw.jwtSkewSeconds) &&
    refreshRaw.jwtSkewSeconds >= 0
  )
    refresh.jwtSkewSeconds = Math.floor(refreshRaw.jwtSkewSeconds);

  const sequence = Array.isArray(value.sequence) ? value.sequence : [];
  const rules = Array.isArray(value.rules) ? value.rules : [];
  const replace = Array.isArray(value.replace) ? value.replace : [];

  const profile: Profile = {
    id: asString(value.id, `${where}.id`),
    name: asString(value.name, `${where}.name`),
    hosts: asStringArray(value.hosts, `${where}.hosts`),
    sequence: sequence.map((s, j) => coerceStep(s, `${where}.sequence[${j}]`)),
    rules: rules.map((r, j) => coerceRule(r, `${where}.rules[${j}]`)),
    replace: replace.map((t, j) => coerceTarget(t, `${where}.replace[${j}]`)),
    refresh,
  };

  // Optional per-request filter: keep only non-empty, trimmed method/path lists.
  if (isObject(value.match)) {
    const match: NonNullable<Profile["match"]> = {};
    if (Array.isArray(value.match.methods)) {
      const methods = value.match.methods
        .filter((m): m is string => typeof m === "string")
        .map((m) => m.trim().toUpperCase())
        .filter((m) => m !== "");
      if (methods.length > 0) match.methods = [...new Set(methods)];
    }
    if (Array.isArray(value.match.paths)) {
      const paths = value.match.paths
        .filter((p): p is string => typeof p === "string")
        .map((p) => p.trim())
        .filter((p) => p !== "");
      if (paths.length > 0) match.paths = [...new Set(paths)];
    }
    if (match.methods !== undefined || match.paths !== undefined)
      profile.match = match;
  }

  // Redirect-following / session-cookie replay (for SAML / SSO / form logins).
  if (value.followRedirects === true) profile.followRedirects = true;
  if (value.replaySessionCookies === true) profile.replaySessionCookies = true;

  // Host exclusions + optional link to a Caido scope (resolved by the frontend).
  if (Array.isArray(value.excludeHosts)) {
    const ex = value.excludeHosts
      .filter((h): h is string => typeof h === "string")
      .map((h) => h.trim())
      .filter((h) => h !== "");
    if (ex.length > 0) profile.excludeHosts = [...new Set(ex)];
  }
  if (typeof value.scopeId === "string" && value.scopeId !== "")
    profile.scopeId = value.scopeId;
  if (value.scopeFollowCurrent === true) profile.scopeFollowCurrent = true;

  // Live-capture rules (scraped from live responses) — same shape as Extract.
  if (Array.isArray(value.liveCaptures)) {
    const lc = value.liveCaptures.map((r, j) =>
      coerceRule(r, `${where}.liveCaptures[${j}]`),
    );
    if (lc.length > 0) profile.liveCaptures = lc;
  }

  // Optional post-login health check.
  if (isObject(value.healthCheck) && isObject(value.healthCheck.request)) {
    const hc: NonNullable<Profile["healthCheck"]> = {
      request: coerceStep(
        value.healthCheck.request,
        `${where}.healthCheck.request`,
      ),
    };
    if (Array.isArray(value.healthCheck.status)) {
      const codes = [
        ...new Set(
          value.healthCheck.status.filter(
            (c): c is number =>
              typeof c === "number" &&
              Number.isInteger(c) &&
              c >= 100 &&
              c <= 599,
          ),
        ),
      ];
      if (codes.length > 0) hc.status = codes;
    }
    if (
      typeof value.healthCheck.bodyMatches === "string" &&
      value.healthCheck.bodyMatches !== ""
    )
      hc.bodyMatches = value.healthCheck.bodyMatches;
    if (
      typeof value.healthCheck.bodyAbsent === "string" &&
      value.healthCheck.bodyAbsent !== ""
    )
      hc.bodyAbsent = value.healthCheck.bodyAbsent;
    profile.healthCheck = hc;
  }

  return profile;
}

/**
 * Validate an already-parsed value into a `Config`, throwing a helpful error
 * if it is not a TokenSwap config. Accepts both an export file (`{ profiles }`)
 * and a bare `{ profiles }` config, so it also coerces stored values.
 */
export function coerceConfig(data: unknown): Config {
  if (!isObject(data)) throw new Error("Not a TokenSwap config.");
  const profiles = data.profiles;
  if (!Array.isArray(profiles)) {
    throw new Error("Expected a `profiles` array.");
  }
  const config = emptyConfig();
  config.profiles = profiles.map((p, i) => coerceProfile(p, i));
  return config;
}

/** Parse an export file's text into a `Config`, validating its shape. */
export function parseConfig(text: string): Config {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error("The file is not valid JSON.");
  }
  return coerceConfig(data);
}
