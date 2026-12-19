/**
 * Seed a throwaway guest Caido for the README media:
 *   - a fresh temporary project
 *   - install the built plugin package
 *   - DNS rewrites so the made-up hosts reach the canned upstream (serve.mjs)
 *   - send the demo auth flows through the proxy, so they land in HTTP history
 *
 * Start a fresh guest Caido first, e.g.
 *   caido-cli --listen 127.0.0.1:8060 --allow-guests --no-sync --no-open --data-path <empty dir>
 * then: CAIDO=http://127.0.0.1:8060 node prepare.mjs
 */
import { graphql, installPlugin, routeHost, sendThroughProxy, useNewProject } from "caido-pictures";
import { DEMO } from "./demo-data.mjs";

const ZIP = process.env.PLUGIN_ZIP ?? "/home/debian/tokenswap_plugin_package.zip";
// A unique name keeps a re-run from colliding with an earlier project; the new
// project is selected, so Detect sees the history this run seeds.
const PROJECT = process.env.PROJECT ?? `TokenSwap demo ${Date.now()}`;

await useNewProject(PROJECT);
console.log(`project created: ${PROJECT}`);

// The plugin is installed instance-wide; a re-run may find it already there.
try {
  const pkg = await installPlugin(ZIP);
  console.log(`plugin installed: ${pkg.id} ${pkg.version}`);
} catch (e) {
  console.log(`plugin install skipped (already installed?): ${e.message}`);
}

await routeHost("api.shop.test", "127.0.0.1");
await routeHost("shop.test", "127.0.0.1");
await routeHost("sso.shop.test", "127.0.0.1");
console.log("dns rewrites set");

// A Caido scope, so the Scope section's "Hosts from" dropdown (reuse a Caido
// scope instead of typing hosts) appears in the shots. Idempotent across re-runs.
try {
  const existing = await graphql(`query { scopes { id name } }`);
  const names = (existing.scopes ?? []).map((s) => s.name);
  if (!names.includes("Shop staging")) {
    const r = await graphql(
      `mutation ($input: CreateScopeInput!) {
         createScope(input: $input) { scope { id name } error { __typename } }
       }`,
      { input: { name: "Shop staging", allowlist: ["*.shop.test"], denylist: ["cdn.shop.test"] } },
    );
    const s = r.createScope?.scope;
    console.log(s ? `scope created: ${s.name}` : `scope create error: ${JSON.stringify(r.createScope?.error)}`);
  } else {
    console.log("scope already present: Shop staging");
  }
} catch (e) {
  console.log(`scope create skipped: ${e.message}`);
}

// JWT flow: login hands out a bearer token, then it is reused on an API call.
await sendThroughProxy({
  method: "POST",
  url: "http://api.shop.test/auth/login",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ email: DEMO.email, password: DEMO.password }),
});
await sendThroughProxy({
  method: "GET",
  url: "http://api.shop.test/orders",
  headers: { Authorization: `Bearer ${DEMO.accessToken}` },
});
await sendThroughProxy({
  method: "POST",
  url: "http://api.shop.test/auth/refresh",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ refreshToken: DEMO.refreshToken }),
});

// Session + CSRF flow: the login page issues a CSRF token and an anon session;
// the POST sends the CSRF token back and the response sets the authed session;
// the account page reuses that session cookie.
await sendThroughProxy({ method: "GET", url: "http://shop.test/login" });
await sendThroughProxy({
  method: "POST",
  url: "http://shop.test/login",
  headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: `session=${DEMO.sessAnon}` },
  body: `csrf_token=${DEMO.csrf}&email=${encodeURIComponent(DEMO.email)}&password=${encodeURIComponent(DEMO.password)}`,
});
await sendThroughProxy({
  method: "GET",
  url: "http://shop.test/account",
  headers: { Cookie: `session=${DEMO.sessAuth}` },
});

console.log("seeded history — ready to record");
