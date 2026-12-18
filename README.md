# TokenSwap

Keep an authenticated session alive while you test, for [Caido](https://caido.io). TokenSwap runs a login (or refresh) sequence, captures the token from the response, and injects a fresh token into the requests you send — a port of Burp's **ATOR** (Authentication Token Obtain and Replace).

> **Pre-release.** The first version is still in development; there is no published package yet. Build it from source (below). Screenshots will be added with the first release.

- [What it does](#what-it-does)
- [Install](#install)
- [Set up your first profile](#set-up-your-first-profile)
- [Extract: capture a token](#extract-capture-a-token)
- [Replace: inject the token](#replace-inject-the-token)
- [Test run](#test-run)
- [Secrets are redacted](#secrets-are-redacted)
- [Build from source](#build-from-source)
- [Licence](#licence)

## What it does

Many apps expire their access token quickly. Instead of logging in again and pasting a new token every few minutes, you describe the login once:

1. **Login sequence** — one or more requests that obtain a token (a login, or a refresh call). A later request can reuse a value captured by an earlier one with `{{VAR}}`.
2. **Extract** — a rule that pulls the token out of a response (by JSON path, regex, or header) and saves it under a name such as `ACCESS_TOKEN`.
3. **Replace** — a rule that injects that value into every matching outgoing request (a header, a query parameter, or a JSON body field).

From then on, TokenSwap obtains a token when one is needed and replaces it in your traffic automatically.

## Install

You need Caido.

1. Build `dist/plugin_package.zip` (see [Build from source](#build-from-source)), or download it from a release once one is published. **Do not unzip it.**
2. In Caido, open **Plugins** in the left sidebar, click **Install Package**, and choose the zip.
3. Open **TokenSwap** from the sidebar.

**One required step:** TokenSwap only runs for hosts you map to it. Open **Settings → Upstream Plugins** and add a rule pointing your target host at TokenSwap. Without it, Caido never asks the plugin to touch your traffic.

## Set up your first profile

On the TokenSwap page:

1. **Scope → Apply to hosts**: the host(s) this profile is for, e.g. `api.shop.test`.
2. **Login sequence**: paste the raw request that obtains the token. Use `{{VAR}}` anywhere to insert a value captured by an extraction rule (useful for a refresh call that needs a refresh token from the login step).

## Extract: capture a token

Choose how to read the token from the response:

- **JSON path** — `$.data.accessToken` reads that field from a JSON body.
- **Regex** — the first capture group, or the whole match if there is none. Reads the body or the header block (pick which). Good for a session cookie: `session=([^;]+)` over the headers.
- **Header** — the value of a response header by name.

Give the captured value a **name** (e.g. `ACCESS_TOKEN`). Reference it elsewhere as `{{ACCESS_TOKEN}}`.

## Replace: inject the token

Choose where the token goes in each outgoing request:

- **Header** — e.g. name `Authorization`, format `Bearer {{ACCESS_TOKEN}}`. An existing header of the same name is replaced, not duplicated.
- **Query** — a query-string parameter.
- **Body** — a top-level field in a JSON body.

## Test run

**Run** sends the login sequence once and shows which value was captured and the request it would inject into — so you can confirm the rule before relying on it. Secrets are hidden by default; switch **Show tokens** to reveal them.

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
