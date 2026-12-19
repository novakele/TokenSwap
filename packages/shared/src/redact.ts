/**
 * Secret-safe text helpers. Captured values are the whole point of the plugin,
 * so anything that reaches a log, a status line, or a preview must go through
 * here: these functions NEVER echo a raw value and NEVER reveal its length.
 */

/** A fixed-width mask shown in place of a captured value. Always this many
 * characters, whatever the real value — so the length never leaks. */
export const MASK = "\u2022".repeat(8);

/** Replace any value with the fixed mask (length-independent). */
export function maskSecret(_value: string): string {
  return MASK;
}

/**
 * A fixed, non-sensitive message for a login error. The raw error text can
 * embed the login request (credentials) or the response (a token), so it is
 * never echoed: the message is chosen from the error's shape, not its content.
 */
export function safeError(err: unknown): string {
  const m = err instanceof Error ? err.message : String(err);
  if (m.includes("captured no value"))
    return "the login ran but captured no token";
  if (m.includes("timed out")) return "the login request timed out";
  return "the login request failed";
}
