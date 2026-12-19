/**
 * TokenSwap live-injection rig. Runs ON the lab VM (dva-docker.incus), where
 * Caido's :8060 listener and the DVA apps on 127.0.0.1 are reachable.
 *
 * It installs the built plugin, maps each test host to TokenSwap in Upstream
 * Plugins, then sends an auth-gated request through the proxy carrying NO
 * credentials of its own. A 200 proves the plugin obtained a token/session and
 * injected it; the same endpoint answers 401/redirect without it (see recon).
 *
 * The profiles themselves are seeded by the TEMP RIG SEED block in the backend
 * init() (the backend has no config until the frontend pushes one, and there is
 * no frontend here). See scripts/rig/README.md.
 *
 * Prereqs on the VM, in order:
 *   1. python3 scripts/rig/oidc-mock.py 9099 &   (before Caido, for the init() discover self-test)
 *   2. caido-cli --listen 127.0.0.1:8060 --allow-guests --no-sync --no-open --data-path <fresh>
 *   3. CAIDO=http://127.0.0.1:8060 PLUGIN_ZIP=<zip> node scripts/rig/rig.mjs
 */
import { graphql, installPlugin, routeHost, sendThroughProxy } from "caido-pictures";

const ZIP = process.env.PLUGIN_ZIP ?? "/home/debian/tokenswap_plugin_package.zip";

// Each flow: a host to map, and one auth-gated request (no credentials) that
// must come back authed once TokenSwap is injecting.
const FLOWS = [
  { name: "VAmPI JWT bearer", host: "vampi.test", port: 5000,
    req: { method: "GET", url: "http://vampi.test:5000/books/v1/bookTitle0" }, want: 200 },
  { name: "OIDC password grant", host: "oidc.test", port: 9099,
    req: { method: "GET", url: "http://oidc.test:9099/protected" }, want: 200 },
  { name: "DVWA CSRF+cookie", host: "dvwa.test", port: 8080,
    req: { method: "GET", url: "http://dvwa.test:8080/index.php" }, want: 200 },
  // SAML uses host "localhost" (the lab hardcodes it in redirects and cookies).
  // No credentials in the live request: the plugin drives the whole SP->IdP->ACS
  // login and replays the SP session cookies, so the attributes page returns 200
  // instead of bouncing (302) to the IdP.
  { name: "SAML SP-initiated SSO", host: "localhost", port: 8180,
    req: { method: "GET", url: "http://localhost:8180/simplesaml/module.php/core/authenticate.php?as=Test-IdP" }, want: 200 },
];

const hosts = [...new Set(FLOWS.map((f) => f.host))];
// localhost resolves to 127.0.0.1 natively; Caido rejects a DNS rewrite for it.
const dnsHosts = hosts.filter((h) => h !== "localhost");

await graphql("mutation($n:String!){createProject(input:{name:$n,temporary:true,compressed:false}){project{id}}}",
  { n: `TokenSwap rig ${Date.now()}` }).catch(() => {});
// Select whatever project exists (guest gets one).
const { projects } = await graphql("{ projects { id } }");
if (projects?.[0]) await graphql("mutation($i:ID!){selectProject(id:$i){currentProject{project{id}}}}", { i: projects[0].id });

try {
  const pkg = await installPlugin(ZIP);
  console.log(`plugin installed: ${pkg.id} ${pkg.version}`);
} catch (e) {
  console.log(`install note: ${e.message}`);
}

// Find the TokenSwap package's plugins and map each host to the backend plugin.
const { pluginPackages } = await graphql("{ pluginPackages { id manifestId name plugins { id manifestId name enabled } } }");
const ours = pluginPackages.find((p) => /tokenswap/i.test(p.manifestId) || /tokenswap/i.test(p.name));
if (!ours) throw new Error("TokenSwap package not found after install");
console.log(`package ${ours.manifestId}: plugins = ${ours.plugins.map((p) => `${p.manifestId}(${p.id})`).join(", ")}`);

for (const h of dnsHosts) await routeHost(h, "127.0.0.1");
console.log(`dns rewrites: ${dnsHosts.join(", ")} -> 127.0.0.1`);

// onUpstream lives in the backend plugin; map only that one (pluginId must be a
// PluginBackend id — a frontend plugin id is rejected). mapAll() does the work.
const backend = ours.plugins.find((p) => /backend/i.test(p.manifestId) || /backend/i.test(p.name));
if (!backend) throw new Error(`no backend plugin in package: ${ours.plugins.map((p) => p.manifestId).join(", ")}`);

const send = async (req) => {
  try {
    return await sendThroughProxy(req);
  } catch (e) {
    return `ERR ${e.message}`;
  }
};
const mapAll = async (enabled) => {
  const cur = await graphql("{ upstreamPlugins { id } }").catch(() => ({ upstreamPlugins: [] }));
  for (const u of cur.upstreamPlugins ?? [])
    await graphql("mutation($i:ID!){deleteUpstreamPlugin(id:$i){deletedId}}", { i: u.id }).catch(() => {});
  if (enabled)
    await graphql(
      "mutation($i:CreateUpstreamPluginInput!){createUpstreamPlugin(input:$i){upstream{id}}}",
      { i: { enabled: true, pluginId: backend.id, allowlist: hosts, denylist: [] } },
    );
  await new Promise((r) => setTimeout(r, 1500));
};

// Control: plugin unmapped, requests carry no credentials -> must be gated (not 200).
await mapAll(false);
const control = {};
for (const f of FLOWS) control[f.name] = await send(f.req);

// Injected: plugin mapped -> must come back authed (200).
await mapAll(true);

let pass = 0;
for (const f of FLOWS) {
  const got = await send(f.req);
  const c = control[f.name];
  const ok = got === f.want && c !== f.want;
  if (ok) pass++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${f.name.padEnd(22)} control=${c} injected=${got} want=${f.want}  (${f.req.method} ${f.req.url})`);
}
console.log(`\n${pass}/${FLOWS.length} flows: gated without TokenSwap, authed with it`);
process.exit(pass === FLOWS.length ? 0 : 1);
