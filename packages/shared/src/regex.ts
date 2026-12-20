/** User-supplied regex helpers: compile-and-cache (never throws on a bad
 * pattern) and a cheap heuristic that warns about catastrophic-backtracking
 * (ReDoS) shapes. We run user patterns against response bodies, so a bad or
 * pathological pattern must not crash or hang the hook. */

const compiled = new Map<string, RegExp | undefined>();

/**
 * Compile `pattern` once and reuse it; returns `undefined` for an invalid
 * pattern instead of throwing. Cached (keyed by pattern, with `has` marking a
 * pattern already seen), so the hook does not recompile the regex on every
 * response.
 */
export function compileRegex(pattern: string): RegExp | undefined {
  if (!compiled.has(pattern)) {
    try {
      compiled.set(pattern, new RegExp(pattern));
    } catch {
      compiled.set(pattern, undefined);
    }
  }
  return compiled.get(pattern);
}

/**
 * A cheap, conservative check for regex shapes that are prone to catastrophic
 * backtracking (ReDoS): a quantified group that is itself quantified, e.g.
 * `(a+)+`, `(a*)*`, `(.*)+`, `(\d+|x){2,}`. Advisory only — callers warn, they
 * never block or reject the pattern. May miss some risky patterns and is not a
 * security control; it is a nudge toward a simpler, anchored pattern.
 */
export function looksRiskyRegex(pattern: string): boolean {
  if (pattern === "") return false;
  // A group whose contents include a quantifier, immediately followed by an
  // outer quantifier (*, +, or {n,}). Nested quantification is the classic
  // exponential-backtracking trigger.
  return (
    /\([^)]*[*+][^)]*\)[*+]/.test(pattern) ||
    /\([^)]*[*+][^)]*\)\{\d+,\d*\}/.test(pattern) ||
    // A quantified group with two identical alternatives — (a|a)+, (\w|\w)* —
    // is the overlapping-alternation ReDoS; the \1 backreference keeps safe
    // distinct alternatives like (foo|bar)+ from matching.
    /\(([^)|]+)\|\1\)(?:[*+]|\{\d+,\d*\})/.test(pattern)
  );
}
