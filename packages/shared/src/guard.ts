/**
 * The anti-lockout state machine. Pure: no SDK, no network, no clock of its own
 * (the caller passes `now`), so it is fully unit-testable — unlike the backend
 * that drives it. This is the plugin's most safety-critical logic: it must never
 * let a broken login keep attempting and lock the user's own account.
 *
 * Two independent guards, both decided from LOGIN events (never from response
 * contents, which cannot prove a token works — the backend injects into every
 * matching request, so a public 200 would otherwise defuse a response signal):
 *
 *  1. Failed-login breaker — a login that throws, captures nothing, or hangs
 *     increments `failures`, backs off exponentially, and stops at
 *     MAX_CONSECUTIVE_FAILURES. A login that SUCCEEDS resets `failures` (sound:
 *     success proves the credentials are valid). Guards the wrong-password vector.
 *  2. Hard obtain ceiling — every successful login is counted; too many in a
 *     short burst or over a long window latches the profile stopped. Guards a
 *     token that logs in fine but is rejected downstream and so re-obtains on
 *     every rejection. Counting logins can't be defused by unrelated responses.
 *
 * Both stops are latched/durable; only `saveConfig` (via a fresh state) clears
 * them. The backend owns the token cache and in-flight de-duplication; this
 * module owns only the decision to obtain and the failure/success bookkeeping.
 */

/** The base backoff after one failed login; it doubles per consecutive failure. */
export const BASE_COOLDOWN_MS = 10_000;

/** The longest the backoff grows to between attempts. */
export const MAX_COOLDOWN_MS = 5 * 60_000;

/** Stop obtaining after this many consecutive FAILED logins. Kept below common
 * lockout thresholds (often 5). A successful login resets the count. */
export const MAX_CONSECUTIVE_FAILURES = 3;

/** The short window the burst ceiling looks back over. */
export const OBTAIN_WINDOW_MS = 10_000;

/** More successful logins than this within OBTAIN_WINDOW_MS latches the profile
 * stopped (a fast storm). */
export const MAX_OBTAINS_PER_WINDOW = 5;

/** The long window the sustained ceiling looks back over. */
export const OBTAIN_LONG_WINDOW_MS = 10 * 60_000;

/** More successful logins than this within OBTAIN_LONG_WINDOW_MS latches the
 * profile stopped (a slow, steady storm). Chosen with headroom over the most
 * aggressive legitimate cadence (a 1-minute interval is ~10 per 10 minutes). */
export const MAX_OBTAINS_PER_LONG_WINDOW = 20;

/** A login step that takes longer than this is treated as a failed login. */
export const LOGIN_TIMEOUT_MS = 30_000;

/** Per-profile guard state. `count`/`obtainedAt` are only for the UI status line
 * and do not affect any decision. No secrets are ever stored here. */
export interface GuardState {
  /** Consecutive failed logins (drives the backoff and the breaker). */
  failures: number;
  /** Epoch ms of the last failed login, for the backoff. */
  failedAt?: number;
  /** Epoch ms of each recent successful login, pruned to the long window. */
  obtainTimes: number[];
  /** Latched true once the obtain ceiling is hit; cleared only by a fresh state. */
  stormStopped: boolean;
  /** The last failure / stopped message (never a token or a secret length). */
  lastError?: string;
  /** Total successful logins (UI only). */
  count: number;
  /** Epoch ms of the last successful login (UI only). */
  obtainedAt?: number;
}

/** A profile's starting guard state (also what `saveConfig` resets it to). */
export function freshGuardState(): GuardState {
  return { failures: 0, obtainTimes: [], stormStopped: false, count: 0 };
}

/** Why the guard is refusing to obtain, for callers that want to branch/report. */
export type StoppedReason = "breaker" | "storm" | "backoff";

export type GuardDecision =
  { obtain: true } | { obtain: false; reason: StoppedReason };

/** The backoff for `failures` consecutive failures: exponential, capped. */
export function cooldownFor(failures: number): number {
  if (failures <= 0) return 0;
  return Math.min(BASE_COOLDOWN_MS * 2 ** (failures - 1), MAX_COOLDOWN_MS);
}

/** Has the failed-login breaker tripped at this failure count? */
export function brokeOff(failures: number): boolean {
  return failures >= MAX_CONSECUTIVE_FAILURES;
}

/** The status message once the failed-login breaker has stopped the profile. */
export function breakerMessage(failures: number): string {
  return `stopped after ${String(failures)} failed logins to avoid locking the account; fix the login and Save to retry`;
}

/** The status message once the hard obtain ceiling has stopped the profile. */
export function stormMessage(): string {
  return "stopped after too many logins in a short time to avoid locking the account; the token is not sticking — check the login and the invalidWhen / 401 rule, then Save to retry";
}

/**
 * May the backend start a login now? Call only when there is no in-flight login
 * to join (a concurrent caller should share the running login regardless). The
 * order matters: the latch and the breaker are checked before the backoff, so a
 * stopped profile reports the right reason.
 */
export function decide(state: GuardState, now: number): GuardDecision {
  if (state.stormStopped) return { obtain: false, reason: "storm" };
  if (state.failures >= MAX_CONSECUTIVE_FAILURES)
    return { obtain: false, reason: "breaker" };
  if (
    state.failedAt !== undefined &&
    now - state.failedAt < cooldownFor(state.failures)
  ) {
    return { obtain: false, reason: "backoff" };
  }
  return { obtain: true };
}

/**
 * Record a successful login. Clears the failed-login count and backoff (a
 * success proves the credentials are valid), then counts the login toward the
 * obtain ceiling and latches the profile stopped if either window is exceeded.
 * Returns a new state; does not mutate the input.
 */
export function recordSuccess(state: GuardState, now: number): GuardState {
  const recent = state.obtainTimes.filter(
    (t) => now - t < OBTAIN_LONG_WINDOW_MS,
  );
  recent.push(now);
  const inBurst = recent.filter((t) => now - t < OBTAIN_WINDOW_MS).length;
  const stormStopped =
    state.stormStopped ||
    inBurst >= MAX_OBTAINS_PER_WINDOW ||
    recent.length >= MAX_OBTAINS_PER_LONG_WINDOW;
  return {
    failures: 0,
    failedAt: stormStopped ? now : undefined,
    obtainTimes: recent,
    stormStopped,
    lastError: stormStopped ? stormMessage() : undefined,
    count: state.count + 1,
    obtainedAt: now,
  };
}

/**
 * Record a failed login (threw, captured nothing, or hung). Increments the
 * failure count and sets the message (the breaker message once it trips, else
 * the caller's already-safe error text). Returns a new state; does not mutate.
 */
export function recordFailure(
  state: GuardState,
  now: number,
  safeMessage: string,
): GuardState {
  const failures = state.failures + 1;
  return {
    ...state,
    failures,
    failedAt: now,
    lastError: brokeOff(failures) ? breakerMessage(failures) : safeMessage,
  };
}
