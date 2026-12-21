# TokenSwap

Keep an authenticated session alive while you test, for [Caido](https://caido.io). TokenSwap runs a login (or refresh) sequence, captures the token from the response, and injects a fresh token into the requests you send — a port of Burp's **ATOR** (Authentication Token Obtain and Replace).

> **Early release.** TokenSwap is published as a signed release on [GitHub](https://github.com/novakele/TokenSwap/releases) — download the plugin package and install it (below), or build it from source. It is not in the Caido store yet.

![TokenSwap detecting a login from captured traffic and filling in a profile to review](images/detect.gif)

- [What it does](#what-it-does)
- [Install](#install)
- [Detect from history](#detect-from-history)
- [Set up a profile by hand](#set-up-a-profile-by-hand)
- [Extract: capture a token](#extract-capture-a-token)
- [Replace: inject the token](#replace-inject-the-token)
- [Refresh: when to obtain a new token](#refresh-when-to-obtain-a-new-token)
- [Under load, and when a login fails](#under-load-and-when-a-login-fails)
- [Examples by auth type](#examples-by-auth-type)
- [Profiles: save, switch, import/export](#profiles-save-switch-importexport)
- [Test run](#test-run)
- [Secrets are redacted](#secrets-are-redacted)
- [Build from source](#build-from-source)
- [Licence](#licence)

## What it does

Many apps expire their access token quickly. Instead of logging in again and pasting a new token every few minutes, you describe the login once:

1. **Login sequence** — one or more requests that obtain a token (a login, or a refresh call). A later request can reuse a value captured by an earlier one with `{{VAR}}`.
2. **Extract** — a rule that pulls the token out of a response (by JSON path, regex, or header) and saves it under a name such as `ACCESS_TOKEN`.
3. **Replace** — a rule that injects that value into every matching outgoing request (a header, a query parameter, a JSON body field, or a form field).

From then on, TokenSwap obtains a token when one is needed and replaces it in your traffic automatically.

Not every session is a bearer token. For a **SAML / SSO** login — a chain of redirects through an identity provider that ends in a session cookie — turn on **Follow redirects during login** and **Replay session cookies**, and TokenSwap drives the whole handshake and replays the resulting cookies. See [SAML / SSO](#saml--sso-a-browser-login-tokenswap-drives-for-you).

You can build this by hand, or let **[Detect from history](#detect-from-history)** propose it from traffic you have already captured.

## Install

You need Caido.

1. Download `plugin_package.zip` from the [latest release](https://github.com/novakele/TokenSwap/releases/latest) (each release is signed), or build it yourself (see [Build from source](#build-from-source)). **Do not unzip it.**
2. In Caido, open **Plugins** in the left sidebar, click **Install Package**, and choose the zip.
3. Open **TokenSwap** from the sidebar.

**One required step:** TokenSwap only runs for hosts you map to it. Open **Settings → Upstream Plugins** and add a rule pointing your target host at TokenSwap. Without it, Caido never asks the plugin to touch your traffic. (Detect and Test run work without this step — it is only needed for live injection into your traffic.)

## Detect from history

The fastest way to start. Proxy some normal traffic for your target first (log in, click around), so the login and a few authenticated requests are in Caido's history. Then:

1. In **Scope → Apply to hosts**, enter the host, e.g. `api.shop.test`.
2. Click **Detect from history**.

TokenSwap reads the in-scope history and looks for a token that a response hands out and that then reappears in later requests, so it knows what to capture and where to inject it. It proposes one or more **candidates**, strongest first:

- **High** — it saw the token reused, so it knows the exact injection point.
- **Medium** — it found a token but did not see it reused, so it guesses a sensible default.

It also reconstructs **multi-step** flows (a login that hands out a refresh token, or a page that hands out a CSRF token, chained into the request that uses it) and groups several tokens from one response (OpenID Connect `access_token` + `id_token`) into a single profile.

Click **Apply** on a candidate to load it as a new profile. **Nothing is applied until you review the fields and Save.**

## Set up a profile by hand

The settings panel has six parts — scope (1), login sequence (2), extract (3), replace (4), browser login (5, optional — for SAML/SSO) and refresh (6):

![The parts of a TokenSwap profile: scope, login sequence, extract, replace, browser login and refresh](images/profile.webp)

On the TokenSwap page:

1. **Profile → Name**: a label for this profile.
2. **Scope → Apply to hosts**: the host(s) this profile is for, e.g. `api.shop.test`. A `*.example.com` entry matches every subdomain (but not the bare domain). Map the same hosts in **Settings → Upstream Plugins** too. The host note turns green once a request has actually matched, confirming the mapping is in place and traffic is flowing.
   - **Reuse a Caido scope instead of typing hosts.** If you have scopes defined in Caido, the **Scope** dropdown lists them by name. Pick the **active scope** (shown first) to follow whichever scope is selected in Caido — the hosts update when you switch scopes — or pick another **named scope** to pin that one. TokenSwap fills the hosts from the scope's allowlist and excludes its denylist (shown as *Excluded:*), using the same glob syntax Caido does. The hosts box is hidden while a scope is linked — edit it in Caido's **Scope** settings, or choose **Enter hosts manually** to type hosts yourself.
3. **Scope filter** (optional): narrow injection within those hosts to certain **methods** (e.g. `GET, POST`) and/or **path prefixes** (e.g. `/api/, /v2/`), so the token goes only where it is needed. Leave blank to inject on every request. A response on a path you never inject into also never drops the token.
4. **Login sequence**: paste the raw request that obtains the token, and set its **host**, **port** and **TLS** — these decide where the request is actually sent. Add more steps with **+ Add step**. Use `{{VAR}}` anywhere to insert a value captured by an extraction rule (useful for a refresh call that needs a refresh token from the login step). For an OAuth2/OIDC server, **Discover (OIDC)** can build this step for you from the server's `.well-known` metadata — see [OAuth2, OpenID Connect, and refresh tokens](#oauth2-openid-connect-and-refresh-tokens).

## Extract: capture a token

Choose how to read the token from the response. Add more rules with **+ Add rule**.

- **JSON path** — `$.data.accessToken` reads that field from a JSON body.
- **Regex** — the first capture group, or the whole match if there is none. Reads the body or the header block (pick which). Good for a session cookie: `session=([^;]+)` over the headers.
- **Header** — the value of a response header by name.

Give the captured value a **name** (e.g. `ACCESS_TOKEN`). Reference it elsewhere as `{{ACCESS_TOKEN}}`. When a profile has more than one step, set **from step** to say which step's response the rule reads.

## Replace: inject the token

Choose where the token goes in each outgoing request. Add more with **+ Add**.

- **Header** — e.g. name `Authorization`, format `Bearer {{ACCESS_TOKEN}}`. An existing header of the same name is replaced, not duplicated.
- **Query** — a query-string parameter.
- **Body (JSON)** — a top-level field in a JSON body.
- **Form** — a field in an `application/x-www-form-urlencoded` body.

For a `Cookie` header, tick **Merge into the existing Cookie header** so your session cookie is upserted into whatever cookies the request already carries, instead of replacing the whole header (which would drop a CSRF cookie, consent, load-balancer affinity, and the like).

If two profiles both cover a host, the one **first in the list** does the live injecting — not necessarily the one selected in the picker. TokenSwap warns you when scopes overlap.

## Live values (per-request CSRF / nonce)

Some apps issue a fresh anti-CSRF token or nonce in every page and expect the next request to echo it — a value the login sequence never sees. Add it under **Live values**: a capture rule (JSON path, regex or header) that TokenSwap runs against *live responses*, keeping the freshest value and injecting it into later requests when you reference it in a Replace target as `{{CSRF}}`.

![Adding a Live values rule that scrapes a per-page CSRF token, injected wherever a Replace target references the variable](images/livevalues.gif)

- Live values are scraped by host (they can arrive on a different path than the one you inject into, e.g. a `GET` form page issues the token the next `POST` needs), and they do not count toward the login's capture check — they come from live traffic, not the obtain.
- The login still obtains your session token as usual; a live value is layered on top, so a profile can inject both a bearer token (from the login) and a per-page CSRF (from live responses).

## Refresh: when to obtain a new token

Under **Refresh**, choose when TokenSwap obtains a fresh token:

- **When missing** — obtain one the first time, then reuse it.
- **On interval** — re-obtain every *n* minutes. Time-based, so it works even for APIs that never signal an expired token in a way the two options below can see.
- **Re-obtain on 401/403** — also drop the cached token when the host rejects a request with one of those status codes, so the next request obtains a new one.
- **Also re-obtain on status codes** — a list of extra codes that mean the same thing for your target, e.g. `419, 440` for session-expired variants.
- **Re-obtain on `WWW-Authenticate`** — drop the token whenever a response carries that header (the server is challenging for fresh credentials).
- **Re-obtain when the response body matches** — a regex for APIs that soft-fail with a `200` and put the error in the body. GraphQL is the common case: an expired token comes back as `200 OK` with `"code":"UNAUTHENTICATED"` in the JSON, which the status check above would miss. Set this to e.g. `UNAUTHENTICATED` and TokenSwap drops the cached token on a match.
- **Refresh before it expires** — TokenSwap reads the token's own expiry — a JWT `exp`, a SAML `NotOnOrAfter`, or an `exp` / `expires_at` inside the token — and re-obtains a configurable number of seconds (default 30) before it expires, instead of waiting for a failure. This is the one proactive option besides the interval. (A JWT that lives less than a minute or two is better left to the reactive 401 rule: refreshing faster than the safety ceiling allows would stop the profile.)

The reactive options (everything but the interval and the JWT one) let the response that reveals the stale token fail once, and the *next* request obtains a fresh one. The interval fires lazily — on the first request after the interval has elapsed, not on a background clock.

Make the body regex specific: match the error envelope (e.g. `"code":\s*"UNAUTHENTICATED"`), not a bare word that could appear in a normal response. Note that a GraphQL *partial success* returns `200` with both `data` and `errors`, so an over-broad regex can re-login on a response that was mostly fine. The scan looks only at text responses and the first 64 KB. Keep the pattern simple: a pattern that nests quantifiers (like `(a+)+`) can be very slow on large responses, and TokenSwap shows a warning next to such a pattern — prefer a plain, anchored match.

## Health check

A captured token is not proof the session works. Turn on **Health check** to send one request right after each login — carrying the token, exactly like your live traffic — and require a healthy response before TokenSwap trusts it.

![Enabling the health check, then a Test run that sends it with the token and reports the session validated](images/health.gif)

- Give it a request (for example `GET /api/me`) and, optionally, the status codes that count as healthy (default: any `2xx`) and a regex the body **must match** (a marker that proves you are logged in) or **must not match** (a login-form marker that would mean the session is not really authenticated).
- If the check fails, the login counts as failed: TokenSwap backs off through the same guard below instead of injecting a token that does not work, and the status line shows why.
- **Test run** runs the health check too and reports *Session validated* when it passes.

## Under load, and when a login fails

- **One login at a time.** When many requests arrive at once with no cached token (a scan, a page's parallel calls), they share a single login instead of each starting their own.
- **Backs off on a failing login, so it never locks your account.** If a login fails, captures nothing, or hangs (a slow login is given up on after 30 seconds), TokenSwap waits before trying again — and the wait **doubles** after each consecutive failure (10s, 20s, 40s… up to 5 minutes). After **three** failures in a row it **stops entirely** and passes requests through untouched until you fix the profile and press Save. This matters most for a wrong password: a broken login left running must not keep hammering the auth server and get *your own* account locked out. A login that succeeds clears the count. While it is backed off or stopped, requests go through un-injected rather than carrying an empty or bad token.
- **Won't chase a token that never sticks.** If a login keeps *succeeding* but the token it returns is rejected downstream over and over — an over-broad invalidWhen / 401 rule, or a token the target won't accept — TokenSwap would re-obtain on every rejection, so it caps how many times it will log in (both a short burst and a running count over several minutes) and then stops until you fix the profile and Save. The cap counts the logins themselves, so unrelated traffic on the same host can't trick it into continuing. A token that worked for a while and only now expired re-obtains normally and never comes near the cap.
- The stop — from either guard — sticks: opening the TokenSwap page or running a Test does not quietly start it trying again.
- **Status.** The Test run panel shows a **Live injection** line — when a token was last obtained, the consecutive-failure count, or the last error (including when it has stopped to protect your account) — so you can tell at a glance whether injection is working.
- The first request after a cold start waits for the login to finish before it is sent; later requests reuse the cached token.

## Examples by auth type

Each auth type can be set up two ways, and the walkthroughs below show both:

- **Automatically** — proxy a login (and a couple of authenticated requests), then click **Detect from history** and TokenSwap reconstructs the profile for you to review and Save.
- **By hand** — build the login sequence, extract and replace rules yourself. Do this when you have no captured traffic yet, or when Detect cannot see the whole flow (a SAML handshake, an unusual login).

They were recorded against a throwaway lab of deliberately vulnerable apps (the OWASP **VAmPI**, **DVWA** and **WebGoat** projects, plus a **SimpleSAMLphp** SAML lab) on a private, non-routable network, so the hosts and tokens shown are disposable test values. The GIFs show the by-hand build; the automatic path is the general [Detect from history](#detect-from-history) flow applied to each shape.

### Bearer token (JWT in a JSON response)

A login returns a token in the JSON body; you send it back as `Authorization: Bearer …`.

![Building a JWT bearer profile by hand and running it](images/auth-jwt.gif)

- **Automatically** — with the login and one authenticated request in history, **Detect** sees the `auth_token` value from the login's JSON response reappear as `Authorization: Bearer …` and proposes a **High**-confidence profile: the JSON-path extract and the header replacement already filled. Review and Save.
- **By hand** —
  - **Login sequence**: one step, `POST /users/v1/login` (host `dva-docker.incus`, port `5000`, TLS off) with the JSON credentials.
  - **Extract**: **JSON path** `$.auth_token` → `AUTH_TOKEN`.
  - **Replace**: **header** `Authorization` = `Bearer {{AUTH_TOKEN}}`.

### Session cookie

A login sets a session cookie; you capture it from the response headers and send it back on every request.

![Building a session-cookie profile by hand and running it](images/auth-cookie.gif)

- **Automatically** — **Detect** sees the `JSESSIONID` from the login's `Set-Cookie` reused in the `Cookie` header of later requests and proposes the capture-and-replay profile. Review and Save.
- **By hand** —
  - **Login sequence**: one step, the form `POST /WebGoat/login` (port `8082`, TLS off).
  - **Extract**: **Regex** `JSESSIONID=([^;]+)` reading the **Headers** → `JSESSIONID`.
  - **Replace**: **header** `Cookie` = `JSESSIONID={{JSESSIONID}}` (tick **Merge into the existing Cookie header** to keep other cookies).

### CSRF token (a two-step form login)

The login form carries a one-time CSRF token, and the server ties it to a session cookie you must send back when you post the credentials. TokenSwap captures both from the first request and chains them into the second with `{{VAR}}`.

![Building a CSRF and session profile by hand and running it](images/auth-csrf.gif)

- **Automatically** — **Detect** reconstructs the **two-step** flow: it sees the `user_token` the `GET /login.php` page issues chained into the `POST /login.php` that uses it, and the session cookie carried alongside, and proposes the multi-step profile parameterised to `{{VAR}}`. Review and Save.
- **By hand** —
  - **Login sequence**: two steps (port `8080`, TLS off): `GET /login.php`, then `POST /login.php` whose body carries `user_token={{USER_TOKEN}}` and whose `Cookie` header is `PHPSESSID={{SESSION}}`.
  - **Extract** (both read **step 0**): **Regex** `name='user_token' value='([0-9a-f]+)'` over the **Body** → `USER_TOKEN`; **Regex** `PHPSESSID=([^;]+)` over the **Headers** → `SESSION`.
  - **Replace**: **header** `Cookie` = `PHPSESSID={{SESSION}}`.

### OAuth2, OpenID Connect, and refresh tokens

These are bearer tokens with a little more shape. Each is a variation on the JWT example above — Detect handles all three, and for the token endpoint itself there is a one-click shortcut.

**Shortcut — discover the endpoint.** If the server publishes an OpenID Connect / OAuth2 discovery document, you do not have to find the token endpoint by hand. In the **Login sequence** section, paste the issuer or `.well-known` URL (e.g. `https://sso.shop.test/realm`) and press **Discover (OIDC)**. TokenSwap reads the `token_endpoint` and adds a login step pointed at it — a form POST with the host, port, TLS and a `password` or `client_credentials` grant filled in, and placeholder credentials for you to replace. (The `authorization_code` grant needs a browser redirect; use [SAML / SSO](#saml--sso-a-browser-login-tokenswap-drives-for-you) for that.) Then add the `$.access_token` extract and the Replace rule as below.

![Discovering an OAuth2/OIDC token endpoint from an issuer URL and building the login step](images/discover.gif)

- **OAuth2** — a `/token` response carries an `access_token` you send as `Authorization: Bearer …`. Identical to the [JWT bearer](#bearer-token-jwt-in-a-json-response) case: **Automatically**, Detect proposes it from the `access_token`'s reuse; **by hand**, JSON path `$.access_token` → `ACCESS_TOKEN`, header `Authorization` = `Bearer {{ACCESS_TOKEN}}`.
- **OpenID Connect** — the `/token` response carries both an `access_token` and an `id_token`. **Automatically**, Detect groups the two values from the one response into a single profile. **By hand**, add a JSON-path extract for each (`$.access_token`, `$.id_token`) and a Replace wherever each is used.
- **Refresh token** — the login returns a short-lived access token and a long-lived refresh token, and a second call exchanges the refresh token for a fresh access token. **Automatically**, Detect reconstructs the two steps and chains the refresh token with `{{REFRESH_TOKEN}}`. **By hand**: step 1 is the login (extract both `ACCESS_TOKEN` and `REFRESH_TOKEN`), step 2 is `POST /refresh` with body `{"refresh_token":"{{REFRESH_TOKEN}}"}` reading the new `ACCESS_TOKEN` from its response; set **Refresh** to re-obtain on 401 (or proactively before the JWT's `exp`) so the short-lived token is renewed without a full re-login.

### SAML / SSO (a browser login TokenSwap drives for you)

A SAML login is not one token — it is a short conversation: the app (the *service provider*) bounces you to an identity provider, you sign in there, and the identity provider posts a signed assertion back to the app, which sets a **session cookie**. A browser follows all those redirects and form posts for you. TokenSwap can do the same.

![Building a SAML/SSO profile by hand: the login sequence, the browser-login switches, and a Test run that establishes the session](images/auth-saml.gif)

- **Automatically** — Detect correlates a single value reused across requests; it does **not** reconstruct a multi-redirect SAML handshake, so there is no auto-candidate for SSO. Build it by hand, below.
- **By hand** — turn on both switches under **Browser login (SAML / SSO)**:
  - **Follow redirects during login** — each login step chases its `3xx` redirects (and the auto-submit form posts you script) to the end, carrying cookies across every hop.
  - **Replay session cookies** — the cookies the login ends up with are replayed onto matching traffic, instead of (or alongside) a Replace rule. This is what keeps you logged in.

  A dynamic value you capture from an HTML page often needs re-encoding before it goes back into a form. Chain it with a filter: `{{VAR|url}}` percent-encodes it (so base64 and `&` survive a form body), and `{{VAR|unhtml}}` decodes the HTML entities a hidden field uses (`&amp;` → `&`). SAML's `AuthState` needs both — `{{AuthState|unhtml|url}}`.

  A worked SP-initiated example (made-up hosts `app.shop.test` / `sso.shop.test`):

  - **Login sequence** — three steps:
    1. `GET https://app.shop.test/login` — the app redirects to the identity provider; following it lands on the sign-in form.
    2. `POST https://sso.shop.test/login?AuthState={{AuthState|unhtml|url}}` with body `username=alex.martin@shop.test&password=…&AuthState={{AuthState|unhtml|url}}` — the identity provider answers with an auto-submit form holding the assertion.
    3. `POST https://app.shop.test/acs` with body `SAMLResponse={{SAMLResponse|url}}&RelayState={{RelayState|url}}` — the app accepts the assertion and sets the session cookie.
  - **Extract** — **Regex** `name="AuthState" value="([^"]*)"` over **step 0**'s body → `AuthState`; `name="SAMLResponse" value="([^"]*)"` over **step 1** → `SAMLResponse`; `name="RelayState" value="([^"]*)"` over **step 1** → `RelayState`.
  - **Replace** — none needed; the session lives in cookies, so **Replay session cookies** carries it.

  **Test run** reports the session it established (how many cookies, never a name or value). As with any login, the safety ceiling applies — and here it matters most: driving the whole flow re-submits your SSO credentials on every re-obtain, so TokenSwap counts each login and will stop before it can lock out your single-sign-on account.

Whichever way you build it, use **Test run** to confirm each one — it obtains the token and shows exactly where it is injected.

## Profiles: save, switch, import/export

Keep as many profiles as you like and switch between them with the picker at the top. Profiles are saved in the plugin's own storage, so they survive a Caido restart.

Use **Export** to download all your profiles as a JSON file, and **Import** to load a file back — handy for moving a setup between projects or sharing one with a teammate. (Exports contain your login requests, so treat the file as sensitive.)

## Test run

**Run** sends the login sequence once and shows which value was captured and the request it would inject into — so you can confirm the rule before relying on it. Secrets are hidden by default; switch **Show tokens** to reveal them. A revealed value is also **decoded** — TokenSwap labels it (JWT, Base64URL, Base64, Hex, URL-encoded or plain), shows its expiry, and expands to the decoded claims or text — so you can see what you captured without reaching for another tool.

![Revealing a captured token and the inspector labelling it JWT, showing its expiry, and expanding the decoded claims](images/inspect.gif)

![A test run: the captured token stays masked and is shown injected into a sample request](images/testrun.gif)

**Try rules against a sample response** — expand this panel and paste a raw HTTP response to see what each extraction rule would capture (masked) and whether your refresh rules would drop the token, all without sending a login. Useful for tuning a rule against a response you already have.

**Recent injections** — once traffic is flowing, the panel lists where and when a token was last injected (method, path, profile), newest first. It never shows a captured value, so it is safe to glance at while you work.

## Access check (test for broken access control)

Updating and re-authenticating several users by hand to test one endpoint is tedious. Open **Access check** (below Test run), paste a request, and pick which profiles to replay it as — each is a logged-in identity, so you can add an admin, a regular user and a second user as separate profiles. Add the **Unauthenticated** baseline too.

![Running an access check across two identities and an unauthenticated baseline, flagging a same verdict as broken access control](images/accesscheck.gif)

TokenSwap sends the request once per identity, injecting that profile's token (obtained through the same anti-lockout guard as live traffic), and compares the responses:

- **same** — two different identities (or the unauthenticated baseline) got a byte-identical success. That is the broken-access-control signal: one of them is seeing data it should not (IDOR / BOLA), or the endpoint is not protected at all.
- **denied** — a `401`/`403`/`404`, i.e. proper authorization.
- **ok** — a distinct response, as expected.

Only the status, response length and the verdict are shown — never the response body, which may hold another user's data.

## Secrets are redacted

Tokens are secrets. TokenSwap hides captured values in the Test run panel until you choose to show them, never records a token, and never shows a secret's length. Check the preview before you share it.

## Build from source

Node 22 or later and pnpm 10.20.0.

```bash
pnpm install
pnpm lint && pnpm typecheck && pnpm test && pnpm build
```

`pnpm build` writes `dist/plugin_package.zip`.

## Licence

[MIT](LICENSE).
