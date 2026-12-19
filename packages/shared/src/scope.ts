/** Host-scope matching for profiles. Pure: no SDK, no network. */

import type { RequestMatch } from "./types";

/**
 * Does any entry in a profile's scope match this host? Entries are matched
 * case-insensitively. An entry may be exact (`api.shop.test`) or a leading
 * wildcard (`*.shop.test`), which matches any single-or-multi label subdomain
 * (`api.shop.test`, `a.b.shop.test`) but not the bare domain (`shop.test`).
 */
export function hostMatches(scope: readonly string[], host: string): boolean {
  const h = host.trim().toLowerCase();
  if (h === "") return false;
  return scope.some((raw) => {
    const s = raw.trim().toLowerCase();
    if (s === "") return false;
    if (s.startsWith("*.")) {
      const suffix = s.slice(1); // ".shop.test"
      return h.length > suffix.length && h.endsWith(suffix);
    }
    return h === s;
  });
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
