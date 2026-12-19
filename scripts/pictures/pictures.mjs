/**
 * Take TokenSwap's README pictures from the seeded guest Caido (run prepare.mjs
 * first). Produces GIFs and WebP stills in OUT (default ./out).
 *
 *   CAIDO=http://127.0.0.1:8060 OUT=./out xvfb-run -a node pictures.mjs [names...]
 *
 * Name one or more of: detect, discover, profile, testrun. With no names, all.
 */
import fs from "node:fs";
import path from "node:path";
import {
  click,
  mark,
  move,
  openCaido,
  recorder,
  still,
  unmark,
} from "caido-pictures";

const OUT = path.resolve(process.env.OUT ?? "out");
fs.mkdirSync(OUT, { recursive: true });
const want = process.argv.slice(2);
const wanted = (name) => want.length === 0 || want.includes(name);

/** Mark a section heading with its number, only if it is on screen. */
async function markHeading(page, name, n) {
  const h = page.getByRole("heading", { name });
  if ((await h.count()) && (await h.first().isVisible())) await mark(page, h.first(), n);
}

const { context, page, go } = await openCaido();

// Open the TokenSwap page and wait for it to render.
await go("/tokenswap");
await page.getByText("Obtain & replace authentication tokens").waitFor({ timeout: 15000 });
await page.waitForTimeout(800);

if (wanted("detect")) {
  try {
    const rec = recorder(page, path.join(OUT, "detect.gif"));
    await rec.start();
    await rec.caption("1 · Point TokenSwap at your target");
    const hosts = page.locator("#ts-hosts");
    await click(page, hosts);
    // fill() atomically, not pressSequentially: per-keystroke re-renders
    // intermittently drop the ", " and the scan then runs on one bogus host
    // ("api.shop.testshop.test") and finds nothing — the old Detect flakiness.
    await hosts.fill("api.shop.test, shop.test");
    await page.waitForTimeout(500);
    await rec.caption("2 · Detect the login from traffic you captured");
    await click(page, page.getByRole("button", { name: "Detect from history" }));
    // The first scan is cold and can take a while; later steps are warm.
    await page.getByText("Detected auth flows").waitFor({ timeout: 30000 });
    await page.waitForTimeout(700);
    await rec.caption("3 · TokenSwap rebuilt each flow — pick one");
    const apply = page.getByRole("button", { name: "Apply" });
    await move(page, apply.first());
    await page.waitForTimeout(500);
    await rec.caption("4 · Apply, review, and Save");
    await click(page, apply.first());
    await page.waitForTimeout(700);
    await click(page, page.getByRole("button", { name: "Save", exact: true }));
    await page.waitForTimeout(900);
    await rec.caption("");
    await rec.stop({ width: 1000 });
  } catch (e) {
    console.log("detect.gif FAILED:", e.message);
  }
}

if (wanted("discover")) {
  try {
    const rec = recorder(page, path.join(OUT, "discover.gif"));
    await rec.start();
    await rec.caption("1 · Paste your OAuth2 / OIDC issuer URL");
    const url = page.getByLabel("OIDC issuer or discovery URL");
    await url.scrollIntoViewIfNeeded();
    await click(page, url);
    await url.fill("");
    await url.pressSequentially("http://sso.shop.test", { delay: 45 });
    await page.waitForTimeout(500);
    await rec.caption("2 · Discover reads the server's .well-known metadata");
    const stepName = page.locator('input[aria-label="Step name"]');
    const before = await stepName.count();
    await click(page, page.getByRole("button", { name: "Discover (OIDC)" }));
    for (let i = 0; i < 40; i++) {
      if ((await stepName.count()) > before) break;
      await page.waitForTimeout(250);
    }
    await page.waitForTimeout(600);
    await rec.caption("3 · A token-endpoint login step is built for you");
    await stepName.last().scrollIntoViewIfNeeded();
    await page.waitForTimeout(400);
    await rec.caption("Fill the credentials, add an Extract rule, and Save");
    await page.waitForTimeout(1100);
    await rec.caption("");
    await rec.stop({ width: 1000 });
  } catch (e) {
    console.log("discover.gif FAILED:", e.message);
  }
}

if (wanted("profile")) {
  try {
    // Start from a single empty profile regardless of any state the frontend
    // persisted on an earlier run (it auto-saves), so Detect cannot stack a
    // second same-named profile and raise an overlap note.
    const profileSelect = page.locator('select[aria-label="Profile"]');
    for (let i = 0; i < 8; i++) {
      if ((await profileSelect.locator("option").count()) <= 1) break;
      await page.getByRole("button", { name: "Delete" }).click();
      await page.waitForTimeout(250);
    }
    await page.getByRole("button", { name: "Delete" }).click(); // reset the last to a fresh blank
    await page.waitForTimeout(400);
    // Load a clean single-step profile (the simple JWT candidate) so the whole
    // anatomy fits in one tall frame.
    await page.locator("#ts-hosts").fill("api.shop.test");
    await page.getByRole("button", { name: "Detect from history" }).click();
    await page.getByText("Detected auth flows").waitFor({ timeout: 10000 });
    await page.waitForTimeout(500);
    await page.getByRole("button", { name: "Apply" }).last().click();
    await page.waitForTimeout(1200);
    // Drop the empty default profile so the anatomy shot shows one unambiguous
    // profile — no "also matched by New profile" overlap note.
    try {
      await page.selectOption('select[aria-label="Profile"]', {
        label: "New profile",
      });
      await page.waitForTimeout(300);
      await page.getByRole("button", { name: "Delete" }).click();
      await page.waitForTimeout(600);
    } catch (e) {
      console.log("profile cleanup skipped:", e.message);
    }
    // Taller than before: the form now also carries the "Hosts from" scope
    // dropdown, the optional Scope filter, the Discover (OIDC) row in the login
    // sequence, the Browser-login (SAML/SSO) section and the extra Refresh
    // options, so the whole anatomy still fits one frame.
    await page.setViewportSize({ width: 1440, height: 2240 });
    await page.evaluate(() => {
      const a = document.querySelector("aside");
      if (a) a.scrollTop = 0;
    });
    await page.waitForTimeout(5200); // let the "Applied" toast fade out
    await markHeading(page, "Scope", 1);
    await markHeading(page, "Login sequence", 2);
    await markHeading(page, "Extract", 3);
    await markHeading(page, "Replace", 4);
    await markHeading(page, "Browser login (SAML / SSO)", 5);
    await markHeading(page, "Refresh", 6);
    await still(page, path.join(OUT, "profile.webp"));
    await unmark(page);
    await page.setViewportSize({ width: 1440, height: 800 });
  } catch (e) {
    console.log("profile.webp FAILED:", e.message);
  }
}

if (wanted("testrun")) {
  try {
    const rec = recorder(page, path.join(OUT, "testrun.gif"));
    await rec.start();
    await rec.caption("Test run — send the login once");
    await click(page, page.getByRole("button", { name: "Run", exact: true }));
    await page.getByText("Injected into request").waitFor({ timeout: 10000 });
    await page.waitForTimeout(800);
    await rec.caption("Token captured (hidden) and injected — confirmed");
    await page.waitForTimeout(900);
    // Also show the client-side dry-run: paste a sample response and see what
    // the rules would capture, without sending a login.
    await rec.caption("Or dry-run your rules against a sample response");
    const summary = page.getByText("Try rules against a sample response");
    await click(page, summary);
    await page.waitForTimeout(400);
    const sample = page.getByPlaceholder("Paste a raw HTTP response", {
      exact: false,
    });
    await click(page, sample);
    await sample.fill(
      [
        "HTTP/1.1 200 OK",
        "Content-Type: application/json",
        "",
        '{"data":{"accessToken":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGV4In0.demo","refreshToken":"rt_demo"}}',
      ].join("\n"),
    );
    await page.waitForTimeout(900);
    await rec.caption("Each rule shows what it captured — value stays hidden");
    await page.waitForTimeout(900);
    await rec.caption("");
    await rec.stop({ width: 1000 });
  } catch (e) {
    console.log("testrun.gif FAILED:", e.message);
  }
}

await context.close();
console.log("done");
