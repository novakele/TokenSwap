# Live-injection rig

Verifies, in a **real `caido-cli`**, that TokenSwap obtains a token/session and
injects it across traffic — for every auth shape, against disposable vulnerable
apps. The pure logic has unit tests; this is the end-to-end check that the Caido
runtime (the `onUpstream` hook, `sdk.requests.send`, the discovery fetch) behaves
as the code assumes. It is also the regression gate after any backend change.

Last run (0.1.3): 4/4 flows **gated without TokenSwap, authed with it**, plus the
`discover()` self-test green.

| Flow | App (on the lab VM) | Proves |
|---|---|---|
| VAmPI JWT bearer | VAmPI `:5000` | JSON extract + `Authorization: Bearer` injection |
| OIDC password grant | `oidc-mock.py :9099` | the discovery-shaped token step + bearer injection |
| DVWA CSRF + session cookie | DVWA `:8080` | two-step `{{VAR}}` chain + `Cookie` merge injection |
| SAML SP-initiated SSO | SimpleSAMLphp SP `:8180` / IdP `:8083` | redirect following + cross-hop cookie **jar** replay |
| discovery self-test | `oidc-mock.py` | real `fetchDiscovery` → `token_endpoint`, logged `[RIG]` |

WebGoat's session-cookie flow is intentionally omitted: its registration is
flaky and its injection mechanism (extract `Set-Cookie` → inject `Cookie`) is the
same one DVWA already exercises.

## Where it runs

Everything runs **on the lab VM**, `debian@dva-docker.incus` (SSH key
`~/.ssh/id_ed25519_dva_lab`). `caido-cli` binds `127.0.0.1`, and the DVA apps are
on `127.0.0.1`, so the driver cannot run from a laptop — copy it to the VM and run
it there. `caido-cli`'s `--listen` port is **both** the GraphQL API and the
forward-proxy. Leave the user's own `:8070` "dva" project alone; the rig uses a
throwaway `:8060` instance on its own `--data-path`.

The driver reuses the `caido-pictures` helper lib, which is already installed in
`~/ts-pics/node_modules`, so run the driver from `~/ts-pics`.

## Steps

```bash
VM=debian@dva-docker.incus ; K=~/.ssh/id_ed25519_dva_lab

# 1. Seed the backend: paste scripts/rig/seed-snippet.ts into
#    packages/backend/src/index.ts just before init()'s closing brace.
#    (The backend has no config without a frontend push, and the rig has none.)

# 2. Build and copy the plugin + scripts to the VM.
pnpm build
scp -i $K dist/plugin_package.zip $VM:/home/debian/tokenswap_plugin_package.zip
scp -i $K scripts/rig/rig.mjs scripts/rig/oidc-mock.py $VM:/home/debian/ts-pics/

# 3. On the VM: start the OIDC mock BEFORE caido-cli (init()'s discover self-test
#    runs at install time and hits it), then a fresh caido-cli under screen.
ssh -i $K $VM '
  screen -dmS tsoidc  bash -c "python3 ~/ts-pics/oidc-mock.py 9099 > /tmp/ts-oidc.log 2>&1"
  D=/tmp/ts-rig-data; rm -rf $D; mkdir -p $D
  screen -dmS tscaido bash -c "~/caido-cli --listen 127.0.0.1:8060 --allow-guests --no-sync --no-open --data-path $D > /tmp/ts-rig-caido.log 2>&1"
'
#    Make sure the SimpleSAMLphp lab is up for the SAML flow:
ssh -i $K $VM 'cd ~/saml-lab && docker compose up -d'

# 4. Run the driver (polls guest-login internally via the lib).
ssh -i $K $VM 'cd ~/ts-pics && CAIDO=http://127.0.0.1:8060 PLUGIN_ZIP=/home/debian/tokenswap_plugin_package.zip node rig.mjs'

# 5. Check the discover() self-test in the caido log.
ssh -i $K $VM 'grep -a "\[RIG\]" /tmp/ts-rig-caido.log'

# 6. Tear down (bracket the pattern so pkill does not match its own ssh command).
ssh -i $K $VM 'screen -S tscaido -X quit; screen -S tsoidc -X quit'
#    REMOVE the seed snippet from init() before committing.
```

## How a flow is judged

For each flow the driver sends an auth-gated request that carries **no
credentials**, first with TokenSwap **unmapped** (control) then **mapped**
(injected). A pass needs the control to be gated (401/redirect) and the injected
request to be `200`. That A/B is what proves TokenSwap did the work, not an open
endpoint.

## Gotchas (learned the hard way)

- **Launch under `screen -dmS`**, not `nohup`/`setsid`: an SSH-detached process
  gets SIGHUP'd when the channel closes.
- **`pkill` matches its own SSH command text.** Use a bracketed pattern
  (`'caido-[c]li --listen 127'`) in its own ssh call, or `screen -S <name> -X quit`.
- **Poll guest-login until it returns a token** before any setup; setup racing
  caido startup throws `PermissionDeniedUserError`. The lib's `graphql()` already
  logs in as guest on first use, so just let it retry.
- **`createUpstreamPlugin.pluginId` is a *backend* plugin id**, not the package id
  and not the frontend plugin — map `package.plugins` where `manifestId` is
  `backend`. The payload is only `{ upstream { id } }` (no `error` field).
- **SAML uses host `localhost`**, because the lab hardcodes it in redirect
  `Location`s and the SP session cookies live under that host. Do not give it a
  made-up host, and do not DNS-rewrite `localhost` (Caido rejects it; it resolves
  to 127.0.0.1 natively).
- **VAmPI `/createdb`** reseeds random `bookTitleNN`; `bookTitle0` belongs to
  `name1` and is a stable auth-gated target.
- Install uses `force: true`, so re-running re-installs and re-runs `init()` (the
  seed + discover self-test) cleanly.

## DVA reference (as of this writing)

- VAmPI `:5000` — login `POST /users/v1/login` `{username,password}`
  (`name1`/`pass1`) → `{"auth_token": JWT}`; gated `GET /books/v1/bookTitle0`.
- DVWA `:8080` — `GET /login.php` sets `PHPSESSID` + hidden `user_token`;
  `POST /login.php` (`admin`/`password`) authenticates that session; gated `/index.php`.
- SimpleSAMLphp — SP `:8180`, IdP `:8083`, user `user1`/`user1pass`, auth source
  `Test-IdP`. See the SAML memory note for the full trace.
