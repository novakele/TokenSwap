# Changelog

## [0.1.0]

First version.

- **Login sequence**: an ordered list of requests, sent top to bottom to obtain a token. A later request can reuse a value captured by an earlier one with `{{VAR}}`.
- **Extract**: pull a value from a response by **JSON path**, **regex** (capture group 1, else the whole match) or **header name**, from the body or the header block, and save it under a name such as `ACCESS_TOKEN`.
- **Replace**: inject a captured value into every matching outgoing request, as a **header** (`Authorization: Bearer {{ACCESS_TOKEN}}`), a **query** parameter, or a **JSON body** field. An existing header is replaced, not duplicated.
- **Scope**: a profile applies only to the hosts you list (and that you map to TokenSwap in Caido's Upstream Plugins settings).
- **Refresh**: reuse the token until it is missing, or re-obtain it on an interval.
- **Test run**: run the sequence once and see which value was captured and where it is injected, with secrets redacted until you choose to show them.
- **Detect from history**: scan the scope's proxy history and pre-fill a profile. It correlates a token issued in a response with where that exact value reappears in later requests (JSON / cookie / JWT / CSRF → any header, cookie, query parameter or body field), ranks the guesses, and fills the rules for you to review — nothing is applied without you saving. It also reconstructs multi-step sequences (a login that issues a refresh token, a page that issues a CSRF token, each chained into the request that uses it, with the captured value parameterised to `{{VAR}}`) and groups several tokens from one response (OpenID Connect `access_token` + `id_token`) into one profile.
- Runs on Caido's `onUpstream` hook; obtains tokens with `sdk.requests.send({ plugins: false })` so it never re-triggers itself.
