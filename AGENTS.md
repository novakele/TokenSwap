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
| `packages/shared/src/types.ts` | The config model: `Profile` (incl. `followRedirects?` and `replaySessionCookies?` for a browser/SAML login; `excludeHosts?` and the Caido-scope link `scopeId?` / `scopeFollowCurrent?`), `SequenceStep`, `ExtractionRule`, `ReplaceTarget`, `RefreshPolicy`, plus the `TestRunResult` shape |
| `packages/shared/src/http.ts` | Parse/serialise raw HTTP messages as text; `parseResponse` into `{ status, headers, rawHeaders, body }`; case-insensitive `getHeader`/`setHeader` (set replaces duplicates) |
| `packages/shared/src/config.ts` | `serializeConfig` / `parseConfig` / `coerceConfig`: the import/export file format and defensive validation (also used to read the stored blob) |
| `packages/shared/src/jsonpath.ts` | A tiny JSON-path reader: `$.data.accessToken`, `a.b[0].c` |
| `packages/shared/src/extract.ts` | `extractToken(rule, response)`: header name, regex (group 1 else whole match), or JSON path |
| `packages/shared/src/inject.ts` | `substituteVars` (a `{{VAR}}` reference may carry a pipe chain of filters — `\|url` percent-encodes, `\|unhtml` decodes HTML entities with `&amp;` last; an unknown filter is a no-op so a typo never empties a value; e.g. `{{AuthState\|unhtml\|url}}`), `referencedVars` (ignores filters), `upsertQuery`, `setJsonField`, `upsertCookie`/`isCookieMerge` (Cookie-header merge), `headerSafe` (strip CR/LF from a header value), and `applyTargets(raw, targets, vars)` which builds the exact bytes to send (used for the test-run preview) |
| `packages/shared/src/engine.ts` | `runSequenceSession(profile, send)`: sends each step (filling `{{VAR}}` from values captured so far), and when `profile.followRedirects` chases each step's `3xx` redirects (up to `MAX_REDIRECTS` 10, GET on 301/302/303 and same method+body on 307/308) carrying a cookie jar across every hop **and** across steps; applies the step's rules to the final response; returns `{ vars, jar }` (vars dropped over `MAX_CAPTURED_LEN`). `runSequence(profile, send)` is a thin wrapper returning just `vars` (back-compat for callers/tests). `send` is injected, so the engine is pure and fully tested |
| `packages/shared/src/cookies.ts` | The host-keyed **cookie jar**, pure. `CookieJar = Record<host, Record<name, value>>`; `emptyJar`, `parseSetCookie` (drops attributes), `addSetCookies(jar, host, values)` (empty value deletes), `cookieHeaderFor(jar, host)` (`"a=1; b=2"`), `jarHasHost`, `jarSize`. The engine feeds it `Set-Cookie` from every hop and sends the matching `Cookie` on the next |
| `packages/shared/src/url.ts` | Platform-neutral URL handling (no `new URL`): `parseAbsoluteUrl`, `resolveLocation(base, location)` (absolute / scheme-relative / root-absolute / relative), `hostHeader(parts)` (adds the port only when non-default). Used to follow a `Location` across hosts |
| `packages/shared/src/refresh.ts` | `shouldInvalidate(refresh, { code, body, authenticate? })`: whether a response means the cached token should be dropped — a 401/403 (opt-in), an extra status code in `statusCodes`, a `WWW-Authenticate` header (opt-in `onAuthenticate`), or a body-matching regex (opt-in; via `compileRegex`, a bad regex never throws). Any one is enough. Pure and tested |
| `packages/shared/src/guard.ts` | **The anti-lockout state machine**, pure and clock-injected (caller passes `now`), so the safety-critical logic is unit-tested rather than rig-only. `decide(state, now)` → obtain / stopped(breaker\|storm\|backoff); `recordSuccess` (resets `failures`, counts the login toward the burst/sustained obtain ceiling, latches `stormStopped`); `recordFailure` (increments `failures`, sets the backoff/breaker message); `freshGuardState` is what `saveConfig` resets to. Owns all the constants (`MAX_CONSECUTIVE_FAILURES` 3, `MAX_OBTAINS_PER_WINDOW` 5 / `OBTAIN_WINDOW_MS` 10s, `MAX_OBTAINS_PER_LONG_WINDOW` 20 / `OBTAIN_LONG_WINDOW_MS` 10m, `cooldownFor`). Exhaustively tested |
| `packages/shared/src/jwt.ts` | `jwtExpMs(token)` / `earliestJwtExpMs(vars)`: read just the `exp` claim for proactive refresh — a platform-neutral base64url decode (no atob/Buffer) + regex, never throws. Pure and tested |
| `packages/shared/src/redact.ts` | Secret-safe text: `MASK` / `maskSecret` (fixed width, length never leaks) and `safeError(err)` (one of three fixed messages, never echoes the raw error). Pure and tested — this is where the no-leak guarantee is locked |
| `packages/shared/src/regex.ts` | `compileRegex(pattern)` (compile-once cache, `undefined` on invalid, never throws) and `looksRiskyRegex(pattern)` (advisory heuristic for nested-quantifier ReDoS shapes; the editor warns, never blocks). Pure and tested |
| `packages/shared/src/scope.ts` | `hostMatches(scope, host)` (case-insensitive: exact, `*.suffix` subdomain wildcard, or a general `*` glob — the same syntax Caido scopes use; globs are compiled once and cached), `scopeAllows(allow, deny, host)` (allow-match AND not deny-match, so a linked Caido scope's allowlist/denylist combine as Caido's do), and `requestMatches(match, { method, path })` (optional per-request narrowing by method / path prefix; absent or empty = any). Pure and tested |
| `packages/shared/src/detect.ts` | `detectFlows(exchanges)`: scans scope history, correlates a token issued in a response with where that exact value reappears in later requests, and returns ready-to-review `Profile`s (the "Detect from history" button). Also reconstructs multi-step sequences (refresh-token / CSRF chains, back-chained via value correlation and parameterised to `{{VAR}}`) and groups several tokens from one response (OIDC access + id) into one profile. Pure and tested |
| `packages/shared/src/discovery.ts` | OAuth2 / OIDC discovery, pure. `discoveryUrl(input)` normalises an issuer or `.well-known` URL to the metadata URL; `parseDiscovery(body)` reads the endpoints (undefined without `token_endpoint`); `fetchDiscovery(send, url)` does the GET with an injected `send` (so the orchestration is unit-tested, like `runSequence`) and returns a `DiscoveryResult`; `buildTokenRequest(endpoint, grant)` builds a form-POST login step (host/port/TLS from the endpoint + placeholder creds); `defaultGrant(doc)` picks `password` then `client_credentials`. Pure and tested |
| `packages/shared/test/` | `unit.test.ts` (incl. `headerSafe` header-injection), `auth-flows.test.ts` (OAuth2, JWT, refresh-token chaining, OpenID Connect, session cookie, CSRF), `engine.test.ts` (captured-value cap), `detect.test.ts`, `refresh.test.ts`, `guard.test.ts` (the anti-lockout state machine, exhaustive), `jwt.test.ts`, `redact.test.ts`, `config.test.ts`, `regex.test.ts`, `scope.test.ts`, `cookies.test.ts`, `url.test.ts`, `saml.test.ts` (the full SP-initiated SAML flow against a mock `send`: redirect-following, the cookie jar, and `{{VAR\|unhtml\|url}}` chaining), and `discovery.test.ts` (OIDC discovery: URL normalising, parsing, `fetchDiscovery` against a mock `send`, and the token-step builder) |
| `packages/backend/src/index.ts` | A **thin adapter** over the pure `shared` modules. Registers `getConfig`/`saveConfig`/`getRuntime`/`getInjectionLog`/`testRun`/`scanHistory`/`discover` (the last a one-line adapter over `shared`'s `fetchDiscovery`, using the same `plugins: false` send), the `onUpstream` hook, and an `onInterceptResponse` hook (drops the cache via `shouldInvalidate` when the profile opts in; only decodes text bodies, capped at 64 KB; passes the `www-authenticate` header). Both hooks resolve the profile with `profileForRequest(host, method, path)` → `scopeAllows(hosts, excludeHosts, host)` + `requestMatches` (the per-request filter), matching a profile with Replace targets **or** a `replaySessionCookies` (cookie-only) profile, so injection **and** invalidation honour the scope filter; after the Replace loop, a `replaySessionCookies` profile merges the jar's cookies for the request host (`cookieHeaderFor`) into the `Cookie` header via `upsertCookie`; `onUpstream` takes `request.toSpec()` up front because a `RequestSpecRaw` exposes the host but not the method/path (and its `getId()` throws). **Anti-lockout is the core invariant** (logic lives in `shared/guard.ts`, exhaustively unit-tested, and re-confirmed end-to-end on a live caido-cli rig). `obtain` runs `runSequenceSession` and is single-flight (`inflight` map, keyed to a `SequenceResult`); on success it calls `recordSuccess` (resets `failures`, counts toward the obtain ceiling) and caches the vars **and the session jar** with its JWT `exp` (`earliestJwtExpMs`) for proactive refresh; on failure `recordFailure`. A `replaySessionCookies` profile whose login established no cookie on any in-scope host counts as a failed login (so a broken SSO backs off, not hammers the account). `resolveVars` serves a cache hit (interval staleness, and proactive-JWT staleness via `hit.exp` − skew, both drop the stale entry), joins an in-flight login, else asks `decide(guard, now)` whether to obtain — `false` (breaker, storm latch, or backoff) passes the request through un-injected. The two guards are sound because they count **logins**, never response contents (we inject into every matching request, so a public 200 cannot defuse them); `onInterceptResponse` makes **no** anti-lockout decision. Durable: `saveConfig` resets a profile's guard only when its key-order-independent `stableKey` changed (so page-mount re-pushes don't re-arm); `testRun` never writes the live cache or clears a stop, and for a `replaySessionCookies` profile it reports the session it established (a cookie count and a masked `Cookie` preview line — never a cookie name or value). A per-profile `activity` record (`seen`/`injectedCount`/`lastInjectedAt`) and a capped `injectionLog` (method/path/time, **never a value**) back the UI's mapping banner and recent-injections list. `onUpstream`/`onInterceptResponse` are wrapped in try/catch; header injections go through `headerSafe`; all surfaced error text goes through `safeError` (from `redact.ts`). Obtains with `sdk.requests.send({ plugins: false })`; `scanHistory` uses `sdk.requests.query()` |
| `packages/frontend/src/views/App.vue` | The config page: a profile switcher with import/export, Scope + Detect (candidate picker, overlapping-scope warning) with a **Hosts from** dropdown to reuse a Caido scope (`sdk.scopes`: Active-scope follow or a named scope → resolves allowlist→`hosts`, denylist→`excludeHosts`, hosts read-only while linked; re-resolved on mount and `onCurrentScopeChange`; the backend only ever sees resolved host lists), repeating Login sequence / Extract / Replace editors (Cookie-merge toggle; a **Discover (OIDC)** input that calls `backend.discover` and appends a `buildTokenRequest` login step), a Browser-login (SAML / SSO) section (Follow-redirects + Replay-session-cookies toggles, with a `{{VAR\|unhtml\|url}}` filter hint), Refresh (interval, on-401, body-match regex), and the Test run panel with a Live-injection status line (polls `getRuntime`) and empty-capture warnings |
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
- Frontend `sdk.scopes.getScopes()` / `getCurrentScope()` / `onCurrentScopeChange(cb)` (a `Scope` is `{ id, name, allowlist[], denylist[] }` of host globs) — frontend only; the backend has no scopes API, so the frontend resolves a linked scope into the profile's host lists and pushes them with `saveConfig`.
- Imports: `caido:plugin` (`SDK`, `DefineAPI`) and `caido:utils` (`RequestSpec`, `Body`).
- Note: the shared package stays platform-neutral (no `TextEncoder`/`TextDecoder`); use the SDK's `getRaw().toText()` and `utf8Length` in `inject.ts`.

## Test in a real Caido

1. Install `dist/plugin_package.zip`, open the **TokenSwap** page in the sidebar.
2. Run a local server offering each auth flow: an OAuth2 `/token` (JSON `access_token`), a login that sets a session cookie, a JWT login, a refresh endpoint, an OpenID `/token` (`access_token` + `id_token`), and a form with a CSRF field.
3. Map the host to TokenSwap in **Settings → Upstream Plugins**.
4. Configure a profile, use **Test run** to confirm the capture, then send real traffic through Replay/Automate and confirm the token is injected and refreshed.

For a scripted end-to-end check against disposable vulnerable apps — JWT (VAmPI), OAuth2/OIDC + discovery (a bundled mock), CSRF + session cookie (DVWA) and SAML SSO (SimpleSAMLphp), each proven **gated without TokenSwap, authed with it** — use the **live-injection rig** in `scripts/rig/` (`README.md` there has the full workflow, run on the `dva-docker.incus` lab VM). Run it after any backend change; the anti-lockout matrix and the pictures pipeline use the same `caido-cli` + `caido-pictures` setup.

## Release

Forgejo (`git.breakme.ca/reparationlanglois/TokenSwap`) is the source. It mirrors to GitHub (`novakele/TokenSwap`), where the Caido store reads releases. **Never commit, merge or tag on GitHub:** the mirror overwrites it.

1. Set the same version in `caido.config.ts` and `package.json`.
2. Add a `## [x.y.z]` section to `CHANGELOG.md`. It becomes the release notes.
3. Push `main` to Forgejo and wait for **Validate** on GitHub.
4. With approval, push the tag `x.y.z` (no `v`) to Forgejo.

GitHub's `release.yml` builds, signs with the `PRIVATE_KEY` secret and publishes `plugin_package.zip` and its `.sig`. Releases are immutable. The plugin ID `tokenswap` and the signing key must never change.
