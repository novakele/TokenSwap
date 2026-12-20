import { parseMessage, parseResponse, type SimpleResponse } from "./http";
import type {
  ExtractionRule,
  ExtractMethod,
  Profile,
  ReplaceTarget,
  SequenceStep,
} from "./types";

/** One stored request and its response, as raw text, for detection. */
export interface HistoryExchange {
  host: string;
  /** The port the request went to; defaults to 443 when unknown. */
  port?: number;
  /** Whether the request used TLS; defaults to true when unknown. */
  tls?: boolean;
  request: string;
  response: string;
}

/** A guessed auth flow, ready to show the user for review. */
export interface DetectedFlow {
  confidence: "high" | "medium";
  /** A short, plain explanation of what was found. */
  reason: string;
  profile: Profile;
}

const MIN_LEN = 8;

const JWT = /^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;

const TOKEN_KEY =
  /^(access[_-]?token|id[_-]?token|refresh[_-]?token|auth[_-]?token|session[_-]?token|csrf[_-]?token|xsrf[_-]?token|api[_-]?key|token|jwt|sid|session|sessionid)$/i;

const SESSION_COOKIE =
  /(sess|sid|auth|jwt|token|\.aspxauth|connect\.sid|jsessionid|phpsessid|xsrf|csrf)/i;

const CSRF_HTML = [
  /<meta[^>]+name=["']csrf-token["'][^>]+content=["']([^"']+)["']/i,
  /<input[^>]+name=["'][^"']*(?:csrf|xsrf|_token)[^"']*["'][^>]+value=["']([^"']+)["']/i,
];

const isJwt = (v: string): boolean => JWT.test(v);
const isTokenKey = (k: string): boolean => TOKEN_KEY.test(k);
const isSessionCookie = (name: string): boolean => SESSION_COOKIE.test(name);

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** Turn a key or cookie name into an UPPER_SNAKE variable name. */
function toVar(s: string): string {
  const name = s
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[.\-\s]+/g, "_")
    .toUpperCase()
    .replace(/[^A-Z0-9_]/g, "");
  return name === "" ? "TOKEN" : name;
}

function slug(s: string): string {
  return s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "");
}

/** Every string leaf of a JSON value, with its path and the key it sat under. */
function* walkJson(
  value: unknown,
  prefix: string,
  depth = 0,
): Generator<{ path: string; key: string; value: string }> {
  if (value === null || typeof value !== "object") return;
  // Hostile history can carry JSON nested thousands deep; cap the recursion so
  // it can't overflow the stack and abort the whole detect run. Real OIDC/
  // token payloads are shallow, so 100 never truncates a genuine flow.
  if (depth > 100) return;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const child = value[i];
      const path = `${prefix}[${i}]`;
      if (child !== null && typeof child === "object")
        yield* walkJson(child, path, depth + 1);
      else if (typeof child === "string") yield { path, key: "", value: child };
    }
  } else {
    for (const [key, child] of Object.entries(value)) {
      const path = prefix === "" ? key : `${prefix}.${key}`;
      if (child !== null && typeof child === "object")
        yield* walkJson(child, path, depth + 1);
      else if (typeof child === "string") yield { path, key, value: child };
    }
  }
}

interface Candidate {
  value: string;
  method: ExtractMethod;
  pattern: string;
  from: "body" | "headers";
  varName: string;
  /** Token-like enough to suggest even if we never saw it reused. */
  strong: boolean;
}

/** Values a response appears to issue: JSON tokens, cookies, JWT/CSRF. */
function tokenCandidates(response: SimpleResponse): Candidate[] {
  const out: Candidate[] = [];

  let body: unknown;
  try {
    body = JSON.parse(response.body);
  } catch {
    body = undefined;
  }
  if (body !== null && typeof body === "object") {
    for (const { path, key, value } of walkJson(body, "")) {
      if (!isTokenKey(key) && !isJwt(value)) continue;
      out.push({
        value,
        method: "json",
        pattern: `$.${path}`,
        from: "body",
        varName: toVar(key),
        strong: true,
      });
    }
  }

  for (const setCookie of response.headers["set-cookie"] ?? []) {
    const eq = setCookie.indexOf("=");
    if (eq === -1) continue;
    const name = setCookie.slice(0, eq).trim();
    const semi = setCookie.indexOf(";", eq);
    const value = (
      semi === -1 ? setCookie.slice(eq + 1) : setCookie.slice(eq + 1, semi)
    ).trim();
    if (value.length < 6) continue;
    out.push({
      value,
      method: "regex",
      pattern: `${escapeRegex(name)}=([^;]+)`,
      from: "headers",
      varName: toVar(name),
      strong: isSessionCookie(name),
    });
  }

  for (const [name, values] of Object.entries(response.headers)) {
    if (name === "set-cookie") continue;
    const value = values[0];
    if (value !== undefined && isJwt(value)) {
      out.push({
        value,
        method: "header",
        pattern: name,
        from: "headers",
        varName: "TOKEN",
        strong: true,
      });
    }
  }

  if (response.body.includes("<")) {
    for (const re of CSRF_HTML) {
      const match = re.exec(response.body);
      const value = match?.[1];
      if (value !== undefined && value.length >= MIN_LEN) {
        // CSRF is not "strong": only suggest it when it is actually reused
        // (i.e. as a step in a chain), never on its own.
        out.push({
          value,
          method: "regex",
          pattern: re.source,
          from: "body",
          varName: "CSRF",
          strong: false,
        });
      }
    }
  }

  return out;
}

/** Where a value is reused in one request, as a replacement target. */
function findUsage(
  request: string,
  value: string,
  varName: string,
): ReplaceTarget | undefined {
  const m = parseMessage(request);
  const hole = `{{${varName}}}`;

  for (const [name, headerValue] of m.headers) {
    if (headerValue.includes(value)) {
      return {
        location: "header",
        name,
        format: headerValue.split(value).join(hole),
      };
    }
  }

  const path = m.startLine.split(" ")[1] ?? "";
  const q = path.indexOf("?");
  if (q !== -1) {
    for (const pair of path.slice(q + 1).split("&")) {
      const eq = pair.indexOf("=");
      if (eq === -1) continue;
      const rawVal = pair.slice(eq + 1);
      const decoded = safeDecode(rawVal);
      if (rawVal.includes(value)) {
        return {
          location: "query",
          name: safeDecode(pair.slice(0, eq)),
          format: rawVal.split(value).join(hole),
        };
      }
      if (decoded.includes(value)) {
        return {
          location: "query",
          name: safeDecode(pair.slice(0, eq)),
          format: decoded.split(value).join(hole),
        };
      }
    }
  }

  let bodyIsJson = false;
  try {
    const obj: unknown = JSON.parse(m.body);
    if (obj !== null && typeof obj === "object") {
      bodyIsJson = true;
      for (const leaf of walkJson(obj, "")) {
        if (leaf.key !== "" && leaf.value.includes(value)) {
          return {
            location: "body",
            name: leaf.key,
            format: leaf.value.split(value).join(hole),
          };
        }
      }
    }
  } catch {
    // body is not JSON; try form encoding below
  }

  // application/x-www-form-urlencoded body
  if (!bodyIsJson && m.body.includes("=")) {
    for (const pair of m.body.split("&")) {
      const eq = pair.indexOf("=");
      if (eq === -1) continue;
      const rawVal = pair.slice(eq + 1);
      const decoded = safeDecode(rawVal);
      if (rawVal.includes(value)) {
        return {
          location: "form",
          name: safeDecode(pair.slice(0, eq)),
          format: rawVal.split(value).join(hole),
        };
      }
      if (decoded.includes(value)) {
        return {
          location: "form",
          name: safeDecode(pair.slice(0, eq)),
          format: decoded.split(value).join(hole),
        };
      }
    }
  }

  return undefined;
}

const defaultTarget = (varName: string): ReplaceTarget => ({
  location: "header",
  name: "Authorization",
  format: `Bearer {{${varName}}}`,
});

function describeTarget(target: ReplaceTarget): string {
  const kind =
    target.location === "header"
      ? "header"
      : target.location === "query"
        ? "query parameter"
        : "body field";
  return `the ${target.name} ${kind}`;
}

interface Producer {
  exId: number;
  cand: Candidate;
}

const prodKey = (p: Producer): string =>
  `${p.exId}:${p.cand.pattern}:${p.cand.varName}`;

/**
 * Look at a scope's history and guess auth flows for the user to review.
 *
 * - Single step: a response issues a token whose exact value reappears in a
 *   later (non-issuing) request, so we know where to inject it.
 * - Multi step: when an issuing request itself reuses a value captured from an
 *   earlier response (a refresh token, a CSRF token), that earlier exchange is
 *   added as a prior step and the value is parameterised to `{{VAR}}`.
 * - Grouped: several tokens from one response (OIDC access + id) become one
 *   profile with several rules and replacements.
 *
 * Returns ready-to-review profiles, strongest and richest first. Pure: the
 * backend passes the exchanges in.
 */
export function detectFlows(
  exchanges: readonly HistoryExchange[],
): DetectedFlow[] {
  const n = exchanges.length;
  const reqRaw = exchanges.map((e) => e.request);
  const issued = exchanges.map((e) =>
    tokenCandidates(parseResponse(e.response)),
  );
  const isIssuer = issued.map((list) => list.length > 0);
  const hostOf = exchanges.map((e) => e.host);
  const portOf = exchanges.map((e) => e.port);
  const tlsOf = exchanges.map((e) => e.tls);

  const producers: Producer[] = [];
  issued.forEach((list, exId) => {
    for (const cand of list)
      if (cand.value.length >= MIN_LEN) producers.push({ exId, cand });
  });

  // Dependency edges: an issuing request (a step) reuses an earlier token.
  const edges: Array<{ consumer: number; producer: Producer }> = [];
  for (let c = 0; c < n; c++) {
    if (isIssuer[c] !== true) continue;
    const raw = reqRaw[c] ?? "";
    for (const p of producers) {
      if (p.exId === c) continue;
      if (raw.includes(p.cand.value)) edges.push({ consumer: c, producer: p });
    }
  }
  const intermediate = new Set<string>();
  for (const e of edges) intermediate.add(prodKey(e.producer));
  const depsOf = (c: number): Producer[] =>
    edges.filter((e) => e.consumer === c).map((e) => e.producer);

  // A token is "terminal" when it is reused in a request that issues nothing
  // (ordinary traffic), which is where we want to inject it.
  const terminalTarget = (
    value: string,
    varName: string,
    issuerExId: number,
  ): ReplaceTarget | undefined => {
    for (let j = 0; j < n; j++) {
      if (j === issuerExId || isIssuer[j] === true) continue;
      const found = findUsage(reqRaw[j] ?? "", value, varName);
      if (found !== undefined) return found;
    }
    return undefined;
  };

  const flows: DetectedFlow[] = [];
  const seen = new Set<string>();

  for (let t = 0; t < n; t++) {
    if (isIssuer[t] !== true) continue;

    const terminals = (issued[t] ?? []).filter(
      (c) => c.value.length >= MIN_LEN,
    );
    const reused = terminals.flatMap((cand) => {
      const target = terminalTarget(cand.value, cand.varName, t);
      return target === undefined ? [] : [{ cand, target }];
    });

    let group: Array<{ cand: Candidate; target: ReplaceTarget }>;
    let correlated: boolean;
    if (reused.length > 0) {
      group = reused;
      correlated = true;
    } else {
      const strong = terminals.filter(
        (c) => c.strong && !intermediate.has(prodKey({ exId: t, cand: c })),
      );
      if (strong.length === 0) continue;
      group = strong.map((cand) => ({
        cand,
        target: defaultTarget(cand.varName),
      }));
      correlated = false;
    }

    // Collapse candidates that resolve to the same injection point with the
    // same value (e.g. a token echoed in both the JSON body and a Set-Cookie):
    // keep the one with the most robust extraction (json > header > regex).
    const methodRank = (mth: ExtractMethod): number =>
      mth === "json" ? 0 : mth === "header" ? 1 : 2;
    const byTarget = new Map<
      string,
      { cand: Candidate; target: ReplaceTarget }
    >();
    for (const g of group) {
      const sig = `${g.target.location}|${g.target.name}|${g.target.format}`;
      const cur = byTarget.get(sig);
      if (
        cur === undefined ||
        methodRank(g.cand.method) < methodRank(cur.cand.method)
      ) {
        byTarget.set(sig, g);
      }
    }
    group = [...byTarget.values()];

    // Back-chain the sequence: dependencies first, the terminal step last.
    const order: number[] = [];
    const visiting = new Set<number>();
    const build = (exId: number): void => {
      if (order.includes(exId) || visiting.has(exId)) return;
      visiting.add(exId);
      for (const dep of depsOf(exId)) build(dep.exId);
      visiting.delete(exId);
      if (!order.includes(exId)) order.push(exId);
    };
    build(t);

    const stepIndex = new Map<number, number>();
    order.forEach((exId, i) => stepIndex.set(exId, i));

    // Give every distinct captured value a unique variable name, so two
    // different values never collide on one name.
    const nameByKey = new Map<string, string>();
    const usedNames = new Set<string>();
    const allocName = (key: string, base: string): string => {
      const existing = nameByKey.get(key);
      if (existing !== undefined) return existing;
      let name = base;
      let i = 2;
      while (usedNames.has(name)) name = `${base}_${i++}`;
      usedNames.add(name);
      nameByKey.set(key, name);
      return name;
    };
    for (const exId of order)
      for (const dep of depsOf(exId)) allocName(prodKey(dep), dep.cand.varName);
    for (const g of group)
      allocName(prodKey({ exId: t, cand: g.cand }), g.cand.varName);
    const nameOf = (key: string, fallback: string): string =>
      nameByKey.get(key) ?? fallback;

    const steps: SequenceStep[] = order.map((exId) => {
      let raw = reqRaw[exId] ?? "";
      for (const dep of depsOf(exId)) {
        const name = nameOf(prodKey(dep), dep.cand.varName);
        raw = raw.split(dep.cand.value).join(`{{${name}}}`);
      }
      const line = parseMessage(reqRaw[exId] ?? "").startLine;
      return {
        id: `step-${exId}-${slug(line)}`,
        name: line.split(" ").slice(0, 2).join(" ") || "Step",
        host: hostOf[exId] ?? "",
        port: portOf[exId] ?? 443,
        tls: tlsOf[exId] ?? true,
        raw,
      };
    });

    const rules: ExtractionRule[] = [];
    const ruleSeen = new Set<string>();
    const addRule = (exId: number, cand: Candidate, varName: string): void => {
      const key = `${exId}:${cand.pattern}:${varName}`;
      if (ruleSeen.has(key)) return;
      ruleSeen.add(key);
      rules.push({
        id: `rule-${varName}`,
        name: varName,
        method: cand.method,
        pattern: cand.pattern,
        from: cand.from,
        step: stepIndex.get(exId) ?? order.length - 1,
      });
    };
    for (const exId of order)
      for (const dep of depsOf(exId))
        addRule(dep.exId, dep.cand, nameOf(prodKey(dep), dep.cand.varName));
    for (const g of group)
      addRule(
        t,
        g.cand,
        nameOf(prodKey({ exId: t, cand: g.cand }), g.cand.varName),
      );

    // Rewrite each replacement's placeholder to the allocated name.
    const replace = group.map((g) => {
      const name = nameOf(prodKey({ exId: t, cand: g.cand }), g.cand.varName);
      return name === g.cand.varName
        ? g.target
        : {
            ...g.target,
            format: g.target.format
              .split(`{{${g.cand.varName}}}`)
              .join(`{{${name}}}`),
          };
    });
    const varNames = group.map((g) =>
      nameOf(prodKey({ exId: t, cand: g.cand }), g.cand.varName),
    );
    const host = hostOf[t] ?? "";
    const profile: Profile = {
      id: `profile-${slug(host)}-${slug(varNames.join("+"))}`,
      name: `${host} · ${varNames.join(" + ")}`,
      hosts: [host],
      sequence: steps,
      rules,
      replace,
      refresh: { mode: "missing" },
    };

    const signature = [
      host,
      rules
        .map((r) => `${r.pattern}@${r.step ?? -1}`)
        .sort()
        .join(","),
      replace
        .map((r) => `${r.location}:${r.name}`)
        .sort()
        .join(","),
    ].join("|");
    if (seen.has(signature)) continue;
    seen.add(signature);

    const targets = group.map((g) => describeTarget(g.target)).join(" and ");
    const names = varNames.join(" and ");
    const reason =
      steps.length > 1
        ? `Reconstructed a ${steps.length}-step sequence capturing ${names}, injected into ${targets}.`
        : correlated
          ? `Captured ${names}, reused in ${targets} of later requests.`
          : `Found ${names}; no reuse seen, so defaulting to ${targets}.`;

    flows.push({ confidence: correlated ? "high" : "medium", reason, profile });
  }

  return flows.sort((a, b) =>
    a.confidence === b.confidence
      ? b.profile.sequence.length - a.profile.sequence.length
      : a.confidence === "high"
        ? -1
        : 1,
  );
}
