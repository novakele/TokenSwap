# README pictures

Scripts that take TokenSwap's README images and GIFs from a real Caido, with
made-up data, and check them against the Caido store's limits.

The engine (Caido helpers, recording, the store-limit check) comes from the
shared [`caido-pictures`](https://git.breakme.ca/reparationlanglois/Caido-pictures)
package — fix it there, then bump its version in `package.json`. The files here
are TokenSwap's own. This is a separate package (its own `node_modules`), outside
the plugin build.

## Files

- `serve.mjs` — a canned upstream on `127.0.0.1:80` answering the demo auth
  flows (JWT bearer, session cookie + CSRF, and an OAuth2/OIDC discovery document
  + token endpoint on `sso.shop.test`) with made-up data. Needs privilege to bind
  port 80, which keeps the recorded hosts free of a `:port` suffix.
- `demo-data.mjs` — the made-up tokens and credentials the demo uses.
- `prepare.mjs` — seeds a fresh guest Caido: a temporary project, installs the
  built plugin, adds DNS rewrites so the made-up hosts reach `serve.mjs`, and
  sends the demo flows through the proxy so they land in HTTP history.
- `pictures.mjs` — drives the TokenSwap UI with Chromium and writes the
  Detect / Discover (OIDC) / profile / Test-run GIFs and stills into `out/`.
- `examples.mjs` — records a build-it-by-hand GIF per auth type (JWT, session
  cookie, CSRF) against the live DVA lab (`DVA_HOST`, default
  `dva-docker.incus`); its Test runs hit the real apps, so they must be up.

## Usage

Needs Node 22+. A headless host also needs `xvfb` and Chromium's libraries
(`npx playwright install --with-deps chromium`).

```bash
pnpm install

# 1. a throwaway guest Caido on its own empty folder (not your real instance)
caido-cli --listen 127.0.0.1:8060 --allow-guests --no-sync --no-open --data-path /tmp/caido-pics &

# 2. the canned upstream (binds port 80)
sudo node serve.mjs &

# 3. seed the project, plugin, DNS rewrites and demo history
CAIDO=http://127.0.0.1:8060 PLUGIN_ZIP=../../dist/plugin_package.zip node prepare.mjs

# 4. record — xvfb-run on a headless host; name steps to take only some
CAIDO=http://127.0.0.1:8060 OUT=out xvfb-run -a node pictures.mjs   # detect discover profile testrun

# 4b. the per-auth-type walkthroughs (these hit the real DVA lab)
CAIDO=http://127.0.0.1:8060 OUT=out xvfb-run -a node examples.mjs   # jwt cookie csrf

# 5. check Caido's limits, then copy out/* into ../../images/
pnpm check
```

Each image is checked as ≤ 100 KB WebP, a GIF ≤ 40 million pixels, the README
≤ 2 MiB.
