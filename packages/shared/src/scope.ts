/** Host-scope matching for profiles. Pure: no SDK, no network. */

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
