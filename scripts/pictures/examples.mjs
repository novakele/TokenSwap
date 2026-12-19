/**
 * Record one "how to set up a profile by hand" GIF per auth type, against the
 * real DVA lab (a disposable, non-routable .incus TLD of intentionally
 * vulnerable apps — hosts and test tokens are safe to show). Each GIF builds a
 * profile from scratch in the UI and runs Test run with tokens revealed.
 *
 *   CAIDO=http://127.0.0.1:8060 OUT=out xvfb-run -a node examples.mjs [names...]
 *
 * Names: jwt (VAmPI), cookie (WebGoat), csrf (DVWA). No names = all. Each runs
 * in its own fresh page so the Test run panel always starts empty.
 */
import fs from "node:fs";
import path from "node:path";
import { click, openCaido, recorder } from "caido-pictures";

const OUT = path.resolve(process.env.OUT ?? "out");
fs.mkdirSync(OUT, { recursive: true });
const want = process.argv.slice(2);
const wanted = (n) => want.length === 0 || want.includes(n);
const DVA = process.env.DVA_HOST ?? "dva-docker.incus";

const methodLabel = { regex: "Regex", json: "JSON path", header: "Header" };
const locationLabel = { header: "Header", body: "Body (JSON)", form: "Form", query: "Query" };
const fromLabel = { body: "Body", headers: "Headers" };

const section = (page, name) =>
  page.locator("section").filter({ has: page.getByRole("heading", { name }) });
const cards = (page, name) => section(page, name).locator(":scope > div.border");

async function fillProfile(page, rec, spec) {
  await click(page, page.getByRole("button", { name: "New", exact: true }));
  await page.waitForTimeout(400);

  await rec.caption("1 · Name it and set the scope");
  await page.locator("#ts-name").fill(spec.name);
  await page.locator("#ts-hosts").fill(spec.hosts);
  await page.waitForTimeout(700);

  await rec.caption("2 · Describe the login request(s)");
  for (let i = 0; i < spec.steps.length; i++) {
    if (i > 0) await click(page, section(page, "Login sequence").getByText("+ Add step"));
    const s = spec.steps[i];
    const card = cards(page, "Login sequence").nth(i);
    await card.getByLabel("Step name").fill(s.name);
    await card.getByLabel("Host").fill(s.host);
    await card.getByLabel("Port").fill(String(s.port));
    await card.getByLabel("TLS").setChecked(s.tls);
    await card.locator("textarea").fill(s.raw);
    await page.waitForTimeout(500);
  }
  await page.waitForTimeout(400);

  await rec.caption("3 · Capture the value(s) from the response");
  for (let j = 0; j < spec.rules.length; j++) {
    if (j > 0) await click(page, section(page, "Extract").getByText("+ Add rule"));
    const r = spec.rules[j];
    const card = cards(page, "Extract").nth(j);
    await card.getByRole("group", { name: "Extraction method" }).getByRole("button", { name: methodLabel[r.method], exact: true }).click();
    await card.getByLabel("Pattern").fill(r.pattern);
    if (r.method === "regex" && r.from)
      await card.getByRole("group", { name: "Read from" }).getByRole("button", { name: fromLabel[r.from], exact: true }).click();
    await card.getByLabel("Save as variable").fill(r.varName);
    if (r.step !== undefined && spec.steps.length > 1)
      await card.locator('input[type="number"]').fill(String(r.step));
    await page.waitForTimeout(500);
  }
  await page.waitForTimeout(400);

  if (spec.saml) {
    // A SAML/SSO login keeps its session in cookies, so there is no Replace
    // rule — drop the new profile's default bearer rule, then turn on the two
    // Browser-login switches.
    await rec.caption("4 · Turn on the browser-login (SAML / SSO) switches");
    const rm = section(page, "Replace").getByRole("button", { name: "Remove replacement 0" });
    if (await rm.count()) await rm.click();
    await page.waitForTimeout(400);
    const bl = section(page, "Browser login (SAML / SSO)");
    await bl
      .getByRole("group", { name: "Follow redirects during login" })
      .getByRole("button", { name: "On", exact: true })
      .click();
    await bl
      .getByRole("group", { name: "Replay session cookies" })
      .getByRole("button", { name: "On", exact: true })
      .click();
    await page.waitForTimeout(700);
  } else {
    await rec.caption("4 · Inject it into every matching request");
    for (let k = 0; k < spec.targets.length; k++) {
      if (k > 0) await click(page, section(page, "Replace").getByText("+ Add"));
      const t = spec.targets[k];
      const card = cards(page, "Replace").nth(k);
      await card.getByRole("group", { name: "Replacement target" }).getByRole("button", { name: locationLabel[t.location], exact: true }).click();
      await card.getByLabel("Header, key or field name").fill(t.name);
      await card.getByLabel("Value format").fill(t.format);
      await page.waitForTimeout(500);
    }
  }
  await page.waitForTimeout(400);
}

async function record(spec, file) {
  const { context, page, go } = await openCaido({ viewport: { width: 1440, height: 900 } });
  try {
    await go("/tokenswap");
    await page.getByText("Obtain & replace authentication tokens").waitFor({ timeout: 15000 });
    await page.waitForTimeout(600);
    const rec = recorder(page, path.join(OUT, file));
    await rec.start();
    await fillProfile(page, rec, spec);
    await page.getByRole("group", { name: "Show tokens" }).getByRole("button", { name: "Shown", exact: true }).click();
    await rec.caption(
      spec.saml
        ? "5 · Test run — drive the login and replay the session"
        : "5 · Test run — obtain and inject the token",
    );
    await click(page, page.getByRole("button", { name: "Run", exact: true }));
    if (spec.saml) {
      await page.getByText("Established a session", { exact: false }).first().waitFor({ timeout: 25000 });
    } else {
      await page.getByText("Injected into request").waitFor({ timeout: 20000 });
      await page.getByText(spec.expect, { exact: true }).first().waitFor({ timeout: 20000 });
    }
    await page.waitForTimeout(1800);
    await rec.caption("");
    await rec.stop({ width: 1000 });
  } finally {
    await context.close();
  }
}

const specs = {
  jwt: {
    name: "VAmPI — JWT bearer",
    hosts: DVA,
    expect: "AUTH_TOKEN",
    steps: [
      {
        name: "Log in",
        host: DVA,
        port: 5000,
        tls: false,
        raw: `POST /users/v1/login HTTP/1.1\nHost: ${DVA}:5000\nContent-Type: application/json\n\n{"username":"name1","password":"pass1"}`,
      },
    ],
    rules: [{ method: "json", pattern: "$.auth_token", varName: "AUTH_TOKEN" }],
    targets: [{ location: "header", name: "Authorization", format: "Bearer {{AUTH_TOKEN}}" }],
  },
  cookie: {
    name: "WebGoat — session cookie",
    hosts: DVA,
    expect: "JSESSIONID",
    steps: [
      {
        name: "Log in",
        host: DVA,
        port: 8082,
        tls: false,
        raw: `POST /WebGoat/login HTTP/1.1\nHost: ${DVA}:8082\nContent-Type: application/x-www-form-urlencoded\n\nusername=tsdemo&password=tsdemopass`,
      },
    ],
    rules: [{ method: "regex", pattern: "JSESSIONID=([^;]+)", from: "headers", varName: "JSESSIONID" }],
    targets: [{ location: "header", name: "Cookie", format: "JSESSIONID={{JSESSIONID}}" }],
  },
  csrf: {
    name: "DVWA — CSRF login",
    hosts: DVA,
    expect: "SESSION",
    steps: [
      {
        name: "GET login page",
        host: DVA,
        port: 8080,
        tls: false,
        raw: `GET /login.php HTTP/1.1\nHost: ${DVA}:8080\n\n`,
      },
      {
        name: "POST credentials",
        host: DVA,
        port: 8080,
        tls: false,
        raw: `POST /login.php HTTP/1.1\nHost: ${DVA}:8080\nContent-Type: application/x-www-form-urlencoded\nCookie: PHPSESSID={{SESSION}}\n\nusername=admin&password=password&user_token={{USER_TOKEN}}&Login=Login`,
      },
    ],
    rules: [
      { method: "regex", pattern: "name='user_token' value='([0-9a-f]+)'", from: "body", varName: "USER_TOKEN", step: 0 },
      { method: "regex", pattern: "PHPSESSID=([^;]+)", from: "headers", varName: "SESSION", step: 0 },
    ],
    targets: [{ location: "header", name: "Cookie", format: "PHPSESSID={{SESSION}}" }],
  },
  saml: {
    name: "SimpleSAMLphp — SAML / SSO",
    hosts: "localhost",
    saml: true,
    steps: [
      {
        name: "Initiate at the SP",
        host: "localhost",
        port: 8181,
        tls: false,
        raw: `GET /simplesaml/module.php/core/authenticate.php?as=Test-IdP HTTP/1.1\nHost: localhost:8181\n\n`,
      },
      {
        name: "Sign in at the IdP",
        host: "localhost",
        port: 8083,
        tls: false,
        raw: `POST /simplesaml/module.php/core/loginuserpass.php?AuthState={{AuthState|unhtml|url}} HTTP/1.1\nHost: localhost:8083\nContent-Type: application/x-www-form-urlencoded\n\nusername=user1&password=user1pass&AuthState={{AuthState|unhtml|url}}`,
      },
      {
        name: "Post the assertion to the ACS",
        host: "localhost",
        port: 8181,
        tls: false,
        raw: `POST /simplesaml/module.php/saml/sp/saml2-acs.php/Test-IdP HTTP/1.1\nHost: localhost:8181\nContent-Type: application/x-www-form-urlencoded\n\nSAMLResponse={{SAMLResponse|url}}&RelayState={{RelayState|url}}`,
      },
    ],
    rules: [
      { method: "regex", pattern: `name="AuthState" value="([^"]*)"`, from: "body", varName: "AuthState", step: 0 },
      { method: "regex", pattern: `name="SAMLResponse" value="([^"]*)"`, from: "body", varName: "SAMLResponse", step: 1 },
      { method: "regex", pattern: `name="RelayState" value="([^"]*)"`, from: "body", varName: "RelayState", step: 1 },
    ],
    targets: [],
  },
};

for (const [name, spec] of Object.entries(specs)) {
  if (!wanted(name)) continue;
  try {
    await record(spec, `auth-${name}.gif`);
    console.log(`auth-${name}.gif done`);
  } catch (e) {
    console.log(`auth-${name}.gif FAILED:`, e.message);
  }
}
console.log("all done");
