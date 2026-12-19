import type { HealthCheck } from "./types";
import { compileRegex } from "./regex";

/**
 * Evaluate a post-login health check against the response it produced. Returns
 * the FIRST failing condition (status, then body-present, then body-absent), or
 * `{ ok: true, reason: "healthy" }` when every configured condition passes.
 *
 * A malformed `bodyMatches`/`bodyAbsent` regex is skipped rather than failing
 * the check — a user typo must not report an unhealthy session (same convention
 * as `shouldInvalidate` in refresh.ts, via `compileRegex`, which never throws).
 *
 * The `reason` never includes response-body content or any matched substring
 * (strict no-secret-leak rule); only status numbers and the user's own expected
 * status list appear.
 */
export function evaluateHealth(
  resp: { status: number; body: string },
  hc: HealthCheck,
): { ok: boolean; reason: string } {
  const hasStatusList = Array.isArray(hc.status) && hc.status.length > 0;
  const statusOk = hasStatusList
    ? hc.status!.includes(resp.status)
    : resp.status >= 200 && resp.status <= 299;
  if (!statusOk) {
    const expected = hasStatusList
      ? `one of ${hc.status!.join(", ")}`
      : "a 2xx";
    return { ok: false, reason: `status ${resp.status} is not ${expected}` };
  }

  if (hc.bodyMatches !== undefined && hc.bodyMatches !== "") {
    const re = compileRegex(hc.bodyMatches);
    if (re !== undefined && !re.test(resp.body)) {
      return {
        ok: false,
        reason: "the response body did not match the expected pattern",
      };
    }
  }

  if (hc.bodyAbsent !== undefined && hc.bodyAbsent !== "") {
    const re = compileRegex(hc.bodyAbsent);
    if (re !== undefined && re.test(resp.body)) {
      return {
        ok: false,
        reason: "the response body matched the 'absent' pattern",
      };
    }
  }

  return { ok: true, reason: "healthy" };
}
