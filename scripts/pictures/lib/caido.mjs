/**
 * Drive a test Caido: its GraphQL API to prepare data, and Chromium to take pictures.
 * Copied into each plugin's scripts/pictures/lib/. Change it here first, then copy it again.
 *
 * Settings (environment):
 *   CAIDO        Caido's address, default http://127.0.0.1:8080
 *   CAIDO_TOKEN  an access token, when the Caido does not allow guests
 */
import net from "node:net";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright";

export const CAIDO = (process.env.CAIDO ?? "http://127.0.0.1:8080").replace(/\/$/, "");
let token = process.env.CAIDO_TOKEN;

async function post(body, auth) {
  const headers = { "content-type": "application/json" };
  if (auth) headers.authorization = `Bearer ${auth}`;
  const res = await fetch(`${CAIDO}/graphql`, { method: "POST", headers, body: JSON.stringify(body) });
  return res.json();
}

async function guestToken() {
  const json = await post({ query: "mutation { loginAsGuest { token { accessToken } } }" });
  const accessToken = json.data?.loginAsGuest?.token?.accessToken;
  if (!accessToken)
    throw new Error(`Cannot log in to ${CAIDO} as a guest: start it with --allow-guests, or set CAIDO_TOKEN`);
  return accessToken;
}

/** Run a GraphQL query or mutation; throws on errors. */
export async function graphql(query, variables = {}) {
  token ??= await guestToken();
  const json = await post({ query, variables }, token);
  if (json.errors?.length) throw new Error(json.errors.map((e) => e.message).join("; "));
  return json.data;
}

/** Create a temporary project and switch to it. Never deletes anything; a guest can only do it in a fresh Caido. */
export async function useNewProject(name) {
  const created = await graphql(
    "mutation($n: String!) { createProject(input: { name: $n, temporary: true, compressed: false }) { project { id } error { __typename ... on PermissionDeniedUserError { reason } } } }",
    { n: name },
  );
  const id = created.createProject.project?.id;
  if (created.createProject.error?.reason === "GUEST_USER")
    throw new Error("This Caido already has a project, and a guest can only have one. Start a fresh Caido for the pictures, on an empty folder: caido-cli --listen 127.0.0.1:8080 --allow-guests --no-open --data-path <empty folder>");
  if (!id) throw new Error(`Cannot create project ${name}: ${JSON.stringify(created.createProject.error)}`);
  await graphql("mutation($i: ID!) { selectProject(id: $i) { currentProject { project { id } } } }", { i: id });
  return id;
}

/** Make Caido send requests for `host` to `ip` (Settings → Network → DNS rewrites). */
export async function routeHost(host, ip) {
  const { dnsRewrites } = await graphql(
    "{ dnsRewrites { id allowlist resolution { __typename ... on DNSIpResolver { ip } } } }",
  );
  const found = dnsRewrites.find((r) => r.allowlist.includes(host));
  if (found) {
    if (found.resolution.ip !== ip)
      console.warn(`${host} already goes to ${found.resolution.ip ?? "an upstream"} in Caido's DNS rewrites, not ${ip}`);
    return;
  }
  await graphql(
    "mutation($ip: String!, $h: String!) { createDnsRewrite(input: { resolution: { ip: { ip: $ip } }, allowlist: [$h], denylist: [] }) { rewrite { id } } }",
    { ip, h: host },
  );
}

export async function uninstallPlugin(manifestId) {
  const { pluginPackages } = await graphql("{ pluginPackages { id manifestId } }");
  for (const p of pluginPackages.filter((p) => p.manifestId === manifestId))
    await graphql("mutation($i: ID!) { uninstallPluginPackage(id: $i) { deletedId } }", { i: p.id });
}

/**
 * Install a plugin_package.zip through the API (the pictures of installing use the UI instead).
 * Caido 0.60 refuses, with PERMISSION_DENIED, to replace a plugin that is already installed:
 * uninstall it first, which also deletes its settings.
 */
export async function installPlugin(zip) {
  token ??= await guestToken();
  const form = new FormData();
  form.append("operations", JSON.stringify({
    query: "mutation($i: InstallPluginPackageInput!) { installPluginPackage(input: $i) { package { id version } error { __typename ... on OtherUserError { code } } } }",
    variables: { i: { source: { file: null }, force: true } },
  }));
  form.append("map", JSON.stringify({ 0: ["variables.i.source.file"] }));
  form.append("0", new Blob([fs.readFileSync(zip)], { type: "application/zip" }), path.basename(zip));
  const res = await fetch(`${CAIDO}/graphql`, { method: "POST", headers: { authorization: `Bearer ${token}` }, body: form });
  const json = await res.json();
  const result = json.data?.installPluginPackage;
  if (!result?.package) throw new Error(`Install failed: ${JSON.stringify(json.errors ?? result?.error)}`);
  return result.package;
}

/** A Replay session holding `raw` (CRLF line ends), shown under `name`. */
export async function createReplaySession(name, raw, { host = "shop.test", port = 80, tls = false } = {}) {
  const data = await graphql(
    "mutation($i: CreateReplaySessionInput!) { createReplaySession(input: $i) { session { id } } }",
    { i: { kind: "HTTP", requestSource: { raw: { connectionInfo: { host, port, isTLS: tls }, raw: Buffer.from(raw).toString("base64") } } } },
  );
  const id = data.createReplaySession.session.id;
  await graphql("mutation($i: ID!, $n: String!) { renameReplaySession(id: $i, name: $n) { session { id } } }", { i: id, n: name });
  return id;
}

/** Build a raw request: header lines joined with CRLF, Content-Length added for a body. */
export function rawRequest(lines, body = "") {
  const head = body ? [...lines, `Content-Length: ${Buffer.byteLength(body)}`] : lines;
  return `${head.join("\r\n")}\r\n\r\n${body}`;
}

/**
 * Send a request through Caido's proxy, so it appears in HTTP History.
 * Written as given: no headers are added except Host and Content-Length.
 * Resolves with the status code.
 */
export function sendThroughProxy({ method = "GET", url, headers = {}, body = "" }) {
  const proxy = new URL(CAIDO);
  const target = new URL(url);
  const lines = [`${method} ${url} HTTP/1.1`, `Host: ${target.host}`, ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`)];
  if (body || method !== "GET") lines.push(`Content-Length: ${Buffer.byteLength(body)}`);
  return new Promise((resolve, reject) => {
    const socket = net.connect(Number(proxy.port || 80), proxy.hostname, () => socket.write(`${lines.join("\r\n")}\r\n\r\n${body}`));
    let data = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      data = Buffer.concat([data, chunk]);
      const end = data.indexOf("\r\n\r\n");
      if (end < 0) return;
      const head = data.subarray(0, end).toString();
      const length = Number(/content-length: *(\d+)/i.exec(head)?.[1] ?? 0);
      if (data.length - end - 4 >= length) {
        socket.destroy();
        resolve(Number(head.split(" ")[1]));
      }
    });
    socket.on("error", reject);
  });
}

/**
 * Open Caido in Chromium. The profile folder keeps the login between runs.
 * Returns { context, page, go(route), testid(id) }.
 */
export async function openCaido({ profile = ".profile", viewport = { width: 1440, height: 800 } } = {}) {
  const context = await chromium.launchPersistentContext(profile, { viewport });
  const page = context.pages()[0] ?? (await context.newPage());
  page.setDefaultTimeout(8000);
  page.on("pageerror", (e) => console.log("PAGE ERROR", e.message.slice(0, 400)));
  page.on("console", (m) => {
    if (m.type() === "error") console.log("CONSOLE", m.text().slice(0, 400));
  });
  await page.goto(`${CAIDO}/#/`);
  await page.waitForTimeout(3000);
  const guest = page.getByText("Continue as guest");
  if (await guest.count()) {
    await guest.click();
    await page.waitForTimeout(3000);
  }
  // First start: welcome screens. Keep usage analytics off.
  for (let i = 0; i < 5; i++) {
    const next = page.getByRole("button", { name: "Continue" });
    if (!(await next.count())) break;
    if ((await page.innerText("body")).includes("Usage Analytics")) {
      const toggle = page.getByRole("switch").first();
      if (await toggle.isChecked()) await toggle.click({ force: true });
      if (await toggle.isChecked()) throw new Error("Could not turn usage analytics off");
    }
    await next.first().click();
    await page.waitForTimeout(1200);
  }
  const onboarding = page.getByText("Turn off onboarding");
  if (await onboarding.count()) await onboarding.click().catch(() => {});
  return {
    context,
    page,
    go: async (route) => { await page.goto(`${CAIDO}/#${route}`); await page.waitForTimeout(1500); },
    testid: (id) => page.getByTestId(id),
  };
}
