# Changelog

## [0.1.0]

First version.

- **Login sequence**: an ordered list of requests, sent top to bottom to obtain a token. A later request can reuse a value captured by an earlier one with `{{VAR}}`.
- **Extract**: pull a value from a response by **JSON path**, **regex** (capture group 1, else the whole match) or **header name**, from the body or the header block, and save it under a name such as `ACCESS_TOKEN`.
- **Replace**: inject a captured value into every matching outgoing request, as a **header** (`Authorization: Bearer {{ACCESS_TOKEN}}`), a **query** parameter, a **JSON body** field, or a **form** (`application/x-www-form-urlencoded`) field. An existing header is replaced, not duplicated.
- **Scope**: a profile applies only to the hosts you list (and that you map to TokenSwap in Caido's Upstream Plugins settings).
- **Profiles**: keep several profiles and switch between them. They are saved in the plugin's own storage, so they survive a restart, and you can **import/export** them as a JSON file to move them between projects or share a setup.
- **Refresh**: reuse the token until it is missing, re-obtain it on an interval, re-obtain it when the host answers **401/403**, and re-obtain it when the **response body matches a regex** — for APIs that soft-fail with a `200` and an error in the body (GraphQL's `"code":"UNAUTHENTICATED"`), which the status check cannot see.
- **Test run**: run the sequence once and see which value was captured and where it is injected, with secrets redacted until you choose to show them.
- **Detect from history**: scan the scope's proxy history and pre-fill a profile. It correlates a token issued in a response with where that exact value reappears in later requests (JSON / cookie / JWT / CSRF → any header, cookie, query parameter or body field), ranks the guesses, and fills the rules for you to review — nothing is applied without you saving. It also reconstructs multi-step sequences (a login that issues a refresh token, a page that issues a CSRF token, each chained into the request that uses it, with the captured value parameterised to `{{VAR}}`) and groups several tokens from one response (OpenID Connect `access_token` + `id_token`) into one profile. Each run proposes its candidates for you to pick from; a value echoed in several places (e.g. JSON body and a cookie) is captured once, and clashing variable names are made unique. The reconstructed login steps keep each captured request's host, port and TLS, so Test run and live injection reach the right endpoint (HTTP targets included).
- **Editing a login step**: set each step's **host**, **port** and **TLS** so a hand-built profile can target any service; the regex rule picks whether it reads the **body or the header block**; the request box is roomier and resizable.
- **Hand-typed requests just work**: bare `LF` line endings are accepted (not only CRLF) and the `Content-Length` is corrected to match the body before sending.
- The README includes recorded, build-it-by-hand walkthroughs for the common auth types (JWT bearer, session cookie, and a two-step CSRF form login).
- **Holds up under load**: concurrent requests with no cached token share a single login (no stampede); a failed or empty login backs off for a few seconds and passes requests through un-injected rather than hammering the auth server or sending an empty token. The Test run panel shows a **Live injection** status line (last obtained / last error).
- **Cookie merge**: a `Cookie` replacement can upsert its cookie into the request's existing Cookie header instead of replacing the whole header, so other cookies survive.
- **Wildcard scope**: a `*.example.com` entry in a profile's hosts matches every subdomain.
- **Test run warns** when a replacement's value came back empty, so a mis-wired rule is not silently injecting nothing.
- The body-match re-obtain only scans text responses and the first 64 KB, and the docs note how to keep the regex specific (GraphQL partial-success caveat).
- **No re-login storm**: a token that is rejected the instant it is obtained (wrong credentials, or an over-broad invalidWhen / 401 rule) counts against the profile every time it fails to stick — at any traffic rate, not only in a fast burst — so it backs off instead of driving one login per request. A token that worked for a while and then expires normally is *not* counted as a failure and re-obtains at once. A login request that hangs is given up on after 30 seconds and falls into the same backoff.
- A `0`, negative, or cleared (NaN) refresh interval is clamped to at least a minute, so an interval profile cannot re-obtain a token on every request.
- **Won't lock your account**: consecutive login failures back off exponentially (10s, 20s, 40s… capped at 5 minutes) and, after **three** in a row, TokenSwap stops obtaining entirely until you fix the profile and Save — a broken login can't quietly rack up attempts and get your own account locked out. The stop is durable: viewing the TokenSwap page or running a Test no longer silently re-arms it; the count clears only when a token actually works again, or when you change and Save the profile. The failure count and reason show in the Live injection status.
- A login that captures only some of the variables its replacements use is treated as a failed login (and backs off), rather than silently injecting an empty value that the server would reject.
- Login error messages shown in the status line and the Caido log are fixed, generic text — they never echo the raw login request or response, so a credential or token can't leak into a message.
- Values injected into a header have CR/LF stripped, so a captured value can never split or inject extra headers into the outgoing request.
- A captured value larger than 64 KB (almost always a mis-targeted rule that grabbed the whole body) is dropped rather than cached and injected.
- A user regex (extract or invalidWhen) is compiled once and reused, and an invalid pattern is ignored instead of throwing; the editor warns when a pattern nests quantifiers (a `(a+)+`-style ReDoS shape) and could be slow.
- Any unexpected error while injecting now passes the request through unchanged instead of disrupting it.
- Runs on Caido's `onUpstream` hook; obtains tokens with `sdk.requests.send({ plugins: false })` so it never re-triggers itself.
