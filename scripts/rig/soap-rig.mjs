/**
 * SOAP WS-Security flow for the TokenSwap live-injection rig. Runs ON the lab VM.
 * Proves, in a real caido-cli, that TokenSwap obtains a token from a SOAP
 * response (soap extract of BinarySecurityToken) and injects it into an outgoing
 * SOAP request's wsse:Security header (wsse replace), via the onUpstream hook.
 *
 * Needs: the SOAP mock on :9097 (soap-mock.py), a fresh caido-cli, and the
 * plugin built WITH the TEMP SOAP RIG SEED in init(). See scripts/rig/README.md.
 *   CAIDO=http://127.0.0.1:8062 PLUGIN_ZIP=<zip> node soap-rig.mjs
 */
import { graphql, installPlugin, routeHost, sendThroughProxy } from "caido-pictures";

const ZIP = process.env.PLUGIN_ZIP ?? "/home/debian/tokenswap_soap_plugin.zip";
const PORT = 9097;
// A SOAP request carrying NO token; TokenSwap must inject one into wsse:Security.
const ENVELOPE =
  '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><Ping/></s:Body></s:Envelope>';
const req = {
  method: "POST",
  url: `http://soap.test:${PORT}/svc`,
  headers: { "Content-Type": "application/soap+xml" },
  body: ENVELOPE,
};

await graphql(
  "mutation($n:String!){createProject(input:{name:$n,temporary:true,compressed:false}){project{id}}}",
  { n: `soap rig ${Date.now()}` },
).catch(() => {});
const { projects } = await graphql("{ projects { id } }");
if (projects?.[0])
  await graphql("mutation($i:ID!){selectProject(id:$i){currentProject{project{id}}}}", {
    i: projects[0].id,
  });

try {
  const pkg = await installPlugin(ZIP);
  console.log(`plugin installed: ${pkg.id} ${pkg.version}`);
} catch (e) {
  console.log(`install note: ${e.message}`);
}

const { pluginPackages } = await graphql(
  "{ pluginPackages { id manifestId name plugins { id manifestId name enabled } } }",
);
const ours = pluginPackages.find(
  (p) => /tokenswap/i.test(p.manifestId) || /tokenswap/i.test(p.name),
);
if (!ours) throw new Error("TokenSwap package not found after install");
const backend = ours.plugins.find(
  (p) => /backend/i.test(p.manifestId) || /backend/i.test(p.name),
);
if (!backend) throw new Error("no backend plugin in package");

await routeHost("soap.test", "127.0.0.1");

const send = async (r) => {
  try {
    return await sendThroughProxy(r);
  } catch (e) {
    return `ERR ${e.message}`;
  }
};
const mapAll = async (enabled) => {
  const cur = await graphql("{ upstreamPlugins { id } }").catch(() => ({
    upstreamPlugins: [],
  }));
  for (const u of cur.upstreamPlugins ?? [])
    await graphql("mutation($i:ID!){deleteUpstreamPlugin(id:$i){deletedId}}", {
      i: u.id,
    }).catch(() => {});
  if (enabled)
    await graphql(
      "mutation($i:CreateUpstreamPluginInput!){createUpstreamPlugin(input:$i){upstream{id}}}",
      { i: { enabled: true, pluginId: backend.id, allowlist: ["soap.test"], denylist: [] } },
    );
  await new Promise((r) => setTimeout(r, 1500));
};

await mapAll(false);
const control = await send(req); // unmapped -> no token -> 401
await mapAll(true);
const injected = await send(req); // mapped -> token obtained + injected -> 200

const ok = control !== 200 && injected === 200;
console.log(
  `${ok ? "PASS" : "FAIL"}  SOAP WS-Security  control=${control} injected=${injected} want=200`,
);
process.exit(ok ? 0 : 1);
