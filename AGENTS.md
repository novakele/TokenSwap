# TokenSwap: guide for AI agents

Caido plugin. A port of Burp's **ATOR** (Authentication Token Obtain and Replace). The user defines a login sequence, a rule that captures a token from a response, and a rule that injects it into matching requests. TokenSwap keeps the session alive during testing by obtaining a fresh token and replacing it across traffic. Read `README.md` for what users see. Shared design rules for the maintainer's plugins live in the `caido-plugin-design` repo (`DESIGN.md`); the interface mockup is on the maintainer's design canvas.

## Rules

- **Users are not experts.** Keep the README a step-by-step guide with current pictures. If you change visible text or layout, retake the images that show it.
- **This repo is public.** No real hosts, tokens, client data or private addresses in code, tests or images. Use `shop.test`, `alex.martin@shop.test` and made-up values. The one exception is the per-auth-type example media (`images/auth-*.gif`), recorded by the maintainer against a disposable, non-routable lab of intentionally vulnerable apps (`dva-docker.incus`: VAmPI, DVWA, WebGoat); those throwaway hosts and test tokens are deliberately shown. Everywhere else, stay with made-up values.
- **Secrets are the whole point, so handle them carefully.** Redact captured values in any preview or log; reveal only when the user asks. Never log a token. Never show a secret's length.
- **Caido store policy:** no telemetry, no network calls of our own, no self-update, no loading assets from the internet, no obfuscation. Nothing may suggest that Caido made the plugin.
- **Do not push a version tag without the maintainer's approval.** It publishes a release that cannot be changed.
- Independent of the other plugins on purpose. Code taken from them is copied, not imported (`Switch.vue` is copied from BetterScreenshot).

## Commands

Node 22 or later and pnpm 10.20.0 (`mise install` provides both).

```bash
pnpm install
pnpm lint && pnpm typecheck && pnpm test && pnpm build   # same checks as CI
```

The build writes `dist/plugin_package.zip`. `pnpm build:shared` rebuilds `packages/shared/dist`, which the backend and frontend import; run it after changing shared code.

## Layout

| Path | Role |
|---|---|
| `packages/shared/src/types.ts` | The config model: `Profile`, `SequenceStep`, `ExtractionRule`, `ReplaceTarget`, `RefreshPolicy`, plus the `TestRunResult` shape |
| `packages/shared/src/http.ts` | Parse/serialise raw HTTP messages as text; `parseResponse` into `{ status, headers, rawHeaders, body }`; case-insensitive `getHeader`/`setHeader` (set replaces duplicates) |
| `packages/shared/src/config.ts` | `serializeConfig` / `parseConfig` / `coerceConfig`: the import/export file format and defensive validation (also used to read the stored blob) |
| `packages/shared/src/jsonpath.ts` | A tiny JSON-path reader: `$.data.accessToken`, `a.b[0].c` |
| `packages/shared/src/extract.ts` | `extractToken(rule, response)`: header name, regex (group 1 else whole match), or JSON path |
| `packages/shared/src/inject.ts` | `substituteVars`, `referencedVars`, `upsertQuery`, `setJsonField`, `upsertCookie`/`isCookieMerge` (Cookie-header merge), `headerSafe` (strip CR/LF from a header value), and `applyTargets(raw, targets, vars)` which builds the exact bytes to send (used for the test-run preview) |
| `packages/shared/src/engine.ts` | `runSequence(profile, send)`: sends each step (filling `{{VAR}}` from values captured so far), applies the rules for each step, returns the variables (dropping any over `MAX_CAPTURED_LEN`). `send` is injected, so the engine is pure and fully tested |
| `packages/shared/src/refresh.ts` | `shouldInvalidate(refresh, { code, body })`: whether a response means the cached token should be dropped — a 401/403 (opt-in) or a body-matching regex (opt-in; via `compileRegex`, a bad regex never throws). Pure and tested |
| `packages/shared/src/regex.ts` | `compileRegex(pattern)` (compile-once cache, `undefined` on invalid, never throws) and `looksRiskyRegex(pattern)` (advisory heuristic for nested-quantifier ReDoS shapes; the editor warns, never blocks). Pure and tested |
| `packages/shared/src/scope.ts` | `hostMatches(scope, host)`: exact or `*.suffix` wildcard host matching, case-insensitive. Pure and tested |
| `packages/shared/src/detect.ts` | `detectFlows(exchanges)`: scans scope history, correlates a token issued in a response with where that exact value reappears in later requests, and returns ready-to-review `Profile`s (the "Detect from history" button). Also reconstructs multi-step sequences (refresh-token / CSRF chains, back-chained via value correlation and parameterised to `{{VAR}}`) and groups several tokens from one response (OIDC access + id) into one profile. Pure and tested |
| `packages/shared/test/` | `unit.test.ts` (incl. `headerSafe` header-injection), `auth-flows.test.ts` (OAuth2, JWT, refresh-token chaining, OpenID Connect, session cookie, CSRF), `engine.test.ts` (captured-value cap), `detect.test.ts`, `refresh.test.ts`, `regex.test.ts`, and `scope.test.ts` |
| `packages/backend/src/index.ts` | Registers `getConfig`/`saveConfig`/`getRuntime`/`testRun`/`scanHistory`, the `onUpstream` hook, and an `onInterceptResponse` hook (drops the cache via `shouldInvalidate` on 401/403 or a body-match regex when the profile opts in; only decodes text bodies, capped at 64 KB). `obtain` is single-flight (`inflight` map) and records a `ProfileRuntime` per profile (with `failures`). **Anti-lockout is the core invariant** (verified end-to-end on a live caido-cli rig against VAmPI + a counting mock): consecutive failures back off exponentially (`cooldownFor`: `BASE_COOLDOWN_MS` doubling, capped at `MAX_COOLDOWN_MS`) and after `MAX_CONSECUTIVE_FAILURES` (3) the circuit breaker in `resolveVars` stops obtaining until `saveConfig` clears the runtime — so a broken login can never keep attempting and lock the user's own account. A failure is any of: a login that throws or captures nothing (`capturedEnough` requires **every** referenced variable, so a partial capture is a failure, not an empty injection); a login send that hangs (`withTimeout`, `LOGIN_TIMEOUT_MS`); or a token that is rejected (`shouldInvalidate`) before it has ever drawn a non-rejecting response — i.e. a token that does not stick (a broken token, or an on-401/invalidWhen rule matching healthy responses). The last is the rate- and latency-independent signal and lives in `onInterceptResponse`: when a response invalidates, if the cached token's `good` flag is not set it is a strike; a non-rejecting response sets `good` and calls `markWorking` (clear the failures) — that is the only proof-of-working signal, so a lone fresh obtain never resets the count (the breaker must *accumulate*), and a normal expiry of a token that had worked is not a strike. **Correlation note (important Caido facts):** `onInterceptResponse` receives the request *as first seen, before `onUpstream` injected* (our token is not readable there), and `onUpstream`'s `RequestSpecRaw.getId()` throws before send — so a response cannot be matched to our injection by value or id. Instead the hook acts only while a token is cached (`hit !== undefined`): whenever one is cached, `resolveVars` returns it before the backoff/breaker checks, so every request is injected and every response here is ours; when the cache is empty (backoff or a tripped breaker) nothing was injected, so responses are ignored and a passing response cannot clear a tripped breaker. `obtainTimes`/`MAX_OBTAINS_PER_WINDOW` is a secondary hard ceiling on obtains per `OBTAIN_WINDOW_MS`. The breaker is **durable**: `saveConfig` resets a profile's runtime only when that profile's definition actually changed (compared with a key-order-independent `stableKey`), so re-pushing the stored config on every page mount does not re-arm it; `testRun` never writes the live cache or clears a tripped breaker on success (recovery is fixing the profile and Saving). `onInterceptResponse` is wrapped in try/catch like `onUpstream`. `resolveVars`/`coerceConfig` clamp the refresh interval to >= 1 minute. `onUpstream` is wrapped in try/catch (any injection error passes the request through), and header injections go through `headerSafe` (CR/LF stripped). All login error text surfaced to the status line or the Caido log goes through `safeError` — fixed, generic messages that never echo the raw request (credentials) or response (token). Obtains with `sdk.requests.send({ plugins: false })`; matches hosts with `hostMatches`; `scanHistory` uses `sdk.requests.query()`; caches per profile |
| `packages/frontend/src/views/App.vue` | The config page: a profile switcher with import/export, Scope + Detect (candidate picker, overlapping-scope warning), repeating Login sequence / Extract / Replace editors (Cookie-merge toggle), Refresh (interval, on-401, body-match regex), and the Test run panel with a Live-injection status line (polls `getRuntime`) and empty-capture warnings |
| `packages/frontend/src/components/Switch.vue` | The one switch style (copied from BetterScreenshot) |
| `caido.config.ts` | Plugin ID, version, author, bundling |

## How the loop works

1. `onUpstream` fires for a request whose host matches a profile (and that the user mapped to TokenSwap in **Settings → Upstream Plugins** — the plugin cannot map itself).
2. The backend makes sure it has fresh variables for that profile: it reuses the cached ones unless the refresh policy says to obtain again, otherwise it runs the login sequence with `sdk.requests.send(spec, { plugins: false, save: false })`. `plugins: false` is what stops TokenSwap re-triggering its own hook. Concurrent callers share one obtain (`inflight`); a recent failure cools down and the request is passed through un-injected (`resolveVars` → `undefined`).
3. Each captured value is injected into the outgoing request with `spec.setHeader` / `spec.setQuery` / `spec.setBody`, computed by `substituteVars` / `upsertQuery` / `setJsonField` (and `upsertCookie` for a Cookie merge) from `shared` — the same functions the tested `applyTargets` preview uses.

The frontend owns persistence: the config is stored in the plugin's own `sdk.storage` (a single JSON blob) and is the source of truth. On load the frontend reads it, validates it with `coerceConfig`, and pushes it to the backend with `saveConfig`; on every save (and import) it writes `sdk.storage` and calls `saveConfig` again. The backend keeps the config in memory only (it has no storage of its own), so `onUpstream` always has the current rules.

## Caido APIs used

These type-check against `@caido/sdk-backend` / `@caido/sdk-frontend` 0.57 — the full `pnpm lint && pnpm typecheck && pnpm test && pnpm build` passes. The types are confirmed; still sanity-check runtime behaviour in a real Caido:

- `sdk.events.onUpstream(async (sdk, request) => …)` — the callback gets a `RequestSpecRaw`; returning a `RequestSpec` changes what is sent; returning `undefined` passes through.
- `RequestSpec.parse(raw)` (static), then `setHost` / `setPort` / `setTls`.
- `request.toSpec()`, `spec.setHeader` / `setQuery` (query without the leading `?`) / `setBody(new Body(...))`, `spec.getQuery()`, `spec.getBody()?.toText()`.
- `sdk.requests.send(spec, { plugins: false, save: false })` → `{ response }`; `response.getRaw().toText()`.
- `sdk.requests.query().filter('req.host.eq:"…"').first(n).execute()` → `{ items: [{ request, response? }] }`; `item.request.getRaw().toText()`.
- `sdk.events.onInterceptResponse((sdk, request, response) => …)` — read-only; `response.getCode()` for the status, `request.getHost()` for the host.
- Frontend `sdk.storage.get()` (a `JSONValue`) and `sdk.storage.set(value)` for persistence.
- Imports: `caido:plugin` (`SDK`, `DefineAPI`) and `caido:utils` (`RequestSpec`, `Body`).
- Note: the shared package stays platform-neutral (no `TextEncoder`/`TextDecoder`); use the SDK's `getRaw().toText()` and `utf8Length` in `inject.ts`.

## Test in a real Caido

1. Install `dist/plugin_package.zip`, open the **TokenSwap** page in the sidebar.
2. Run a local server offering each auth flow: an OAuth2 `/token` (JSON `access_token`), a login that sets a session cookie, a JWT login, a refresh endpoint, an OpenID `/token` (`access_token` + `id_token`), and a form with a CSRF field.
3. Map the host to TokenSwap in **Settings → Upstream Plugins**.
4. Configure a profile, use **Test run** to confirm the capture, then send real traffic through Replay/Automate and confirm the token is injected and refreshed.

## Release

Forgejo (`git.breakme.ca/reparationlanglois/TokenSwap`) is the source. It mirrors to GitHub (`novakele/TokenSwap`), where the Caido store reads releases. **Never commit, merge or tag on GitHub:** the mirror overwrites it.

1. Set the same version in `caido.config.ts` and `package.json`.
2. Add a `## [x.y.z]` section to `CHANGELOG.md`. It becomes the release notes.
3. Push `main` to Forgejo and wait for **Validate** on GitHub.
4. With approval, push the tag `x.y.z` (no `v`) to Forgejo.

GitHub's `release.yml` builds, signs with the `PRIVATE_KEY` secret and publishes `plugin_package.zip` and its `.sig`. Releases are immutable. The plugin ID `tokenswap` and the signing key must never change.
