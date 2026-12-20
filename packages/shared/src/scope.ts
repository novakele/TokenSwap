/** Host-scope matching for profiles. Pure: no SDK, no network. */

import type { RequestMatch } from "./types";

/** Compiled globs, cached so onUpstream doesn't recompile per request. */
const globCache = new Map<string, RegExp>();

/** Turn a Caido-style host glob (`*` = any run of characters) into an anchored,
 * case-insensitive RegExp. Every other character is matched literally. */
function globToRegExp(glob: string): RegExp {
  let re = globCache.get(glob);
  if (re === undefined) {
    const body = glob.replace(/[.*+?^${}()|[\]\\]/g, (c) =>
      c === "*" ? ".*" : "\\" + c,
    );
    re = new RegExp("^" + body + "$");
    globCache.set(glob, re);
  }
  return re;
}

/**
 * Does any entry in a scope list match this host? Entries are matched
 * case-insensitively, in the same syntax Caido scopes use:
 * - exact — `api.shop.test`;
 * - subdomain wildcard — `*.shop.test`, which matches any sub-label host
 *   (`api.shop.test`, `a.b.shop.test`) but not the bare domain (`shop.test`);
 * - general glob — any other entry containing `*` (`*shop.test`, `api.*`, `*`),
 *   where `*` stands for any run of characters.
 */
export function hostMatches(scope: readonly string[], host: string): boolean {
  const h = host.trim().toLowerCase();
  // A host carrying a control char never legitimately matches scope; rejecting
  // it stops a `\n`-embedded host from sneaking past a `*.` wildcard.
  // eslint-disable-next-line no-control-regex -- control chars are the target
  if (h === "" || /[\u0000-\u001f\u007f]/.test(h)) return false;
  return scope.some((raw) => {
    const s = raw.trim().toLowerCase();
    if (s === "") return false;
    if (s.startsWith("*.")) {
      const suffix = s.slice(1); // ".shop.test"
      return h.length > suffix.length && h.endsWith(suffix);
    }
    if (s.includes("*")) return globToRegExp(s).test(h);
    return h === s;
  });
}

/**
 * Apply a profile's full host scope to a host: the host must match an `allow`
 * entry and no `deny` entry (a deny wins, mirroring how Caido's allowlist /
 * denylist combine). `deny` is the profile's `excludeHosts`.
 */
export function scopeAllows(
  allow: readonly string[],
  deny: readonly string[] | undefined,
  host: string,
): boolean {
  if (!hostMatches(allow, host)) return false;
  if (deny !== undefined && deny.length > 0 && hostMatches(deny, host)) {
    return false;
  }
  return true;
}

/**
 * Does a request fall within a profile's optional per-request filter? Narrows a
 * host match to specific methods and/or path prefixes, so a profile can inject
 * only where the token is needed (e.g. `GET`/`POST` on paths under `/api/`).
 *
 * An absent filter, or an empty `methods`/`paths` list, imposes no restriction.
 * Methods are compared case-insensitively; paths match by prefix.
 */
export function requestMatches(
  match: RequestMatch | undefined,
  req: { method: string; path: string },
): boolean {
  if (match === undefined) return true;
  if (Array.isArray(match.methods) && match.methods.length > 0) {
    const m = req.method.trim().toUpperCase();
    if (!match.methods.some((x) => x.trim().toUpperCase() === m)) return false;
  }
  if (Array.isArray(match.paths) && match.paths.length > 0) {
    if (!match.paths.some((p) => p !== "" && req.path.startsWith(p))) {
      return false;
    }
  }
  return true;
}
