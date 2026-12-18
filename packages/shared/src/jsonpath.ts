/**
 * A tiny JSON-path reader. Handles the common shapes:
 * `$.data.accessToken`, `data.tokens[0]`, `a.b.c`, with or without the `$`.
 * Returns the value as a string, or undefined if the path misses or lands
 * on an object/array.
 */
export function getJsonPath(value: unknown, path: string): string | undefined {
  const parts = path.replace(/^\$\.?/, "").match(/[^.[\]]+/g) ?? [];
  let cur: unknown = value;
  for (const part of parts) {
    if (cur === null || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  if (typeof cur === "string") return cur;
  if (typeof cur === "number" || typeof cur === "boolean") return String(cur);
  return undefined;
}
