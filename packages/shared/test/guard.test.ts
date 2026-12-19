import { describe, expect, it } from "vitest";

import {
  BASE_COOLDOWN_MS,
  breakerMessage,
  cooldownFor,
  decide,
  freshGuardState,
  type GuardState,
  LOGIN_TIMEOUT_MS,
  MAX_CONSECUTIVE_FAILURES,
  MAX_OBTAINS_PER_LONG_WINDOW,
  MAX_OBTAINS_PER_WINDOW,
  OBTAIN_LONG_WINDOW_MS,
  OBTAIN_WINDOW_MS,
  recordFailure,
  recordSuccess,
  stormMessage,
} from "../src/guard";

/** Drive a stream of successful logins at a fixed spacing and return the state
 * after each, so a test can see exactly when a storm latches. */
function stream(spacingMs: number, n: number, start = 0): GuardState[] {
  let s = freshGuardState();
  const out: GuardState[] = [];
  for (let i = 0; i < n; i++) {
    s = recordSuccess(s, start + i * spacingMs);
    out.push(s);
  }
  return out;
}

describe("guard: backoff shape", () => {
  it("is exponential and capped", () => {
    expect(cooldownFor(0)).toBe(0);
    expect(cooldownFor(1)).toBe(BASE_COOLDOWN_MS);
    expect(cooldownFor(2)).toBe(BASE_COOLDOWN_MS * 2);
    expect(cooldownFor(3)).toBe(BASE_COOLDOWN_MS * 4);
    // Never exceeds the cap however many failures.
    expect(cooldownFor(50)).toBe(5 * 60_000);
  });
});

describe("guard: failed-login breaker", () => {
  it("stops after MAX_CONSECUTIVE_FAILURES and reports the breaker message", () => {
    let s = freshGuardState();
    let now = 0;
    for (let i = 1; i <= MAX_CONSECUTIVE_FAILURES; i++) {
      s = recordFailure(s, now, "the login request failed");
      // After each failure, waiting out the backoff still returns the same
      // decision until the count reaches the limit.
      now += cooldownFor(s.failures) + 1;
    }
    expect(s.failures).toBe(MAX_CONSECUTIVE_FAILURES);
    expect(s.lastError).toBe(breakerMessage(MAX_CONSECUTIVE_FAILURES));
    const d = decide(s, now);
    expect(d).toEqual({ obtain: false, reason: "breaker" });
  });

  it("honours the backoff between failures before the breaker trips", () => {
    let s = recordFailure(freshGuardState(), 1000, "x");
    // Immediately after a failure: backing off.
    expect(decide(s, 1000)).toEqual({ obtain: false, reason: "backoff" });
    // Just before the cooldown elapses: still backing off.
    expect(decide(s, 1000 + cooldownFor(1) - 1)).toEqual({
      obtain: false,
      reason: "backoff",
    });
    // After the cooldown: allowed to try again.
    expect(decide(s, 1000 + cooldownFor(1))).toEqual({ obtain: true });
  });

  it("a successful login clears failures and backoff (valid credentials)", () => {
    let s = freshGuardState();
    s = recordFailure(s, 0, "x");
    s = recordFailure(s, 100, "x");
    expect(s.failures).toBe(2);
    s = recordSuccess(s, 200);
    expect(s.failures).toBe(0);
    expect(s.failedAt).toBeUndefined();
    expect(s.lastError).toBeUndefined();
    expect(decide(s, 200)).toEqual({ obtain: true });
  });

  it("wrong creds forever: exactly MAX attempts then permanently stopped", () => {
    // Every attempt fails; the breaker must latch at MAX and never re-open on
    // its own (no success can occur because decide() stops obtaining).
    let s = freshGuardState();
    let attempts = 0;
    let now = 0;
    for (let tick = 0; tick < 1000; tick++) {
      now += 1000; // one request per simulated second
      if (decide(s, now).obtain) {
        attempts++;
        s = recordFailure(s, now, "the login request failed");
      }
    }
    expect(attempts).toBe(MAX_CONSECUTIVE_FAILURES);
  });
});

describe("guard: hard obtain ceiling (burst)", () => {
  it("latches after MAX_OBTAINS_PER_WINDOW in the short window", () => {
    const states = stream(100, MAX_OBTAINS_PER_WINDOW + 3);
    // Not stopped before the limit.
    expect(states[MAX_OBTAINS_PER_WINDOW - 2]?.stormStopped).toBe(false);
    // Stopped exactly at the limit.
    const atLimit = states[MAX_OBTAINS_PER_WINDOW - 1];
    expect(atLimit?.stormStopped).toBe(true);
    expect(atLimit?.lastError).toBe(stormMessage());
    expect(decide(atLimit as GuardState, 9999)).toEqual({
      obtain: false,
      reason: "storm",
    });
  });

  it("does not latch when logins are spread wider than the burst window", () => {
    // One login every (window + 1) ms: never two inside the same short window,
    // and few enough to stay under the sustained ceiling.
    const states = stream(OBTAIN_WINDOW_MS + 1, 10);
    expect(states.every((s) => !s.stormStopped)).toBe(true);
  });
});

describe("guard: hard obtain ceiling (sustained)", () => {
  it("latches after MAX_OBTAINS_PER_LONG_WINDOW over the long window", () => {
    // Spacing wide enough to avoid the burst ceiling but inside the long window.
    const spacing = OBTAIN_WINDOW_MS + 1_000; // 11s: < 5 per 10s
    const states = stream(spacing, MAX_OBTAINS_PER_LONG_WINDOW + 2);
    expect(states[MAX_OBTAINS_PER_LONG_WINDOW - 2]?.stormStopped).toBe(false);
    expect(states[MAX_OBTAINS_PER_LONG_WINDOW - 1]?.stormStopped).toBe(true);
  });

  it("old obtains age out of the long window (a steady legit cadence is fine)", () => {
    // One login every (long window / 10): ~10 live at any time, under the 20
    // ceiling, forever. Models a 1-minute interval profile.
    const spacing = OBTAIN_LONG_WINDOW_MS / 10;
    const states = stream(spacing, 100);
    expect(states.every((s) => !s.stormStopped)).toBe(true);
    // The window is actually pruning (not just under the ceiling by luck).
    const last = states[states.length - 1] as GuardState;
    expect(last.obtainTimes.length).toBeLessThan(MAX_OBTAINS_PER_LONG_WINDOW);
  });
});

describe("guard: the storm latch is durable", () => {
  it("stays stopped across many later successful logins", () => {
    // Trip the burst ceiling, then keep feeding successes: still stopped, and a
    // later success never clears the latch.
    let s = freshGuardState();
    for (let i = 0; i < MAX_OBTAINS_PER_WINDOW; i++) s = recordSuccess(s, i * 10);
    expect(s.stormStopped).toBe(true);
    for (let i = 0; i < 50; i++) {
      s = recordSuccess(s, 1_000_000 + i * 60_000);
      expect(s.stormStopped).toBe(true);
      expect(decide(s, 1_000_000 + i * 60_000)).toEqual({
        obtain: false,
        reason: "storm",
      });
    }
  });

  it("a fresh state (what saveConfig resets to) clears both stops", () => {
    let s = freshGuardState();
    for (let i = 0; i < MAX_OBTAINS_PER_WINDOW; i++) s = recordSuccess(s, i);
    expect(s.stormStopped).toBe(true);
    expect(decide(freshGuardState(), 0)).toEqual({ obtain: true });
  });
});

describe("guard: a successful login that trips the ceiling reports storm, not open", () => {
  it("does not leave the profile obtainable in the same tick", () => {
    let s = freshGuardState();
    for (let i = 0; i < MAX_OBTAINS_PER_WINDOW - 1; i++) s = recordSuccess(s, i);
    expect(decide(s, MAX_OBTAINS_PER_WINDOW)).toEqual({ obtain: true });
    s = recordSuccess(s, MAX_OBTAINS_PER_WINDOW);
    expect(decide(s, MAX_OBTAINS_PER_WINDOW)).toEqual({
      obtain: false,
      reason: "storm",
    });
  });
});

describe("guard: no secret is ever stored or surfaced", () => {
  it("messages carry no value and no length", () => {
    expect(breakerMessage(3)).not.toMatch(/token|bearer|length|\bchars?\b/i);
    expect(stormMessage()).not.toMatch(/token.*=|length|\bchars?\b/i);
  });
  it("constants are sane", () => {
    expect(LOGIN_TIMEOUT_MS).toBeGreaterThan(0);
    expect(MAX_OBTAINS_PER_WINDOW).toBeLessThan(MAX_OBTAINS_PER_LONG_WINDOW);
  });
});
