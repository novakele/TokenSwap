import { compileRegex } from "./regex";
import type { RefreshPolicy } from "./types";

/** The parts of a response the refresh policy inspects to decide if the cached
 * token is no longer valid. */
export interface ResponseSignal {
  /** HTTP status code. */
  code: number;
  /** Decoded response body (empty string when there is none). */
  body: string;
}

/**
 * Decide whether a response means the cached token should be dropped, so the
 * next request obtains a fresh one. Two independent conditions, either enough:
 *
 * - `onUnauthorized` — the host answered 401 or 403.
 * - `invalidWhen` — the response body matches this regex. Covers APIs that
 *   soft-fail with a 200 and an error in the body (GraphQL returns
 *   `{"errors":[{"extensions":{"code":"UNAUTHENTICATED"}}]}` with a 200).
 *
 * A malformed `invalidWhen` regex never throws here; it simply does not match.
 */
export function shouldInvalidate(
  refresh: RefreshPolicy,
  response: ResponseSignal,
): boolean {
  if (
    refresh.onUnauthorized === true &&
    (response.code === 401 || response.code === 403)
  ) {
    return true;
  }
  if (refresh.invalidWhen !== undefined && refresh.invalidWhen !== "") {
    // compileRegex caches and never throws; an invalid pattern yields undefined
    // and simply does not match.
    const re = compileRegex(refresh.invalidWhen);
    if (re !== undefined && re.test(response.body)) return true;
  }
  return false;
}
