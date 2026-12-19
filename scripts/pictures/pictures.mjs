/**
 * Take TokenSwap's README pictures from the seeded guest Caido (run prepare.mjs
 * first). Produces GIFs and WebP stills in OUT (default ./out).
 *
 *   CAIDO=http://127.0.0.1:8060 OUT=./out xvfb-run -a node pictures.mjs [names...]
 *
 * Name one or more of: detect, profile, testrun. With no names, takes all.
 */
import fs from "node:fs";
import path from "node:path";
import sharp from "sharp";
import { openCaido } from "./lib/caido.mjs";
import { click, mark, move, recorder, unmark } from "./lib/record.mjs";

const OUT = path.resolve(process.env.OUT ?? "out");
fs.mkdirSync(OUT, { recursive: true });
const want = process.argv.slice(2);
const wanted = (name) => want.length === 0 || want.includes(name);

/** Save the current page as a WebP still, optionally cropped to {x,y,w,h}. */
async function still(page, file, crop) {
  const png = path.join(OUT, "_tmp.png");
  await page.screenshot({ path: png });
  let img = sharp(png);
  if (crop) img = img.extract({ left: crop.x, top: crop.y, width: crop.w, height: crop.h });
  await img.webp({ quality: 82 }).toFile(path.join(OUT, file));
  fs.rmSync(png, { force: true });
  console.log(`${file}: ${(fs.statSync(path.join(OUT, file)).size / 1024) | 0} KB`);
}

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
    await hosts.fill("");
    await hosts.pressSequentially("api.shop.test, shop.test", { delay: 35 });
    await page.waitForTimeout(400);
    await rec.caption("2 · Detect the login from traffic you captured");
    await click(page, page.getByRole("button", { name: "Detect from history" }));
    await page.getByText("Detected auth flows").waitFor({ timeout: 10000 });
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

if (wanted("profile")) {
  try {
    // Load a clean single-step profile (the simple JWT candidate) so the whole
    // anatomy fits in one tall frame.
    await page.locator("#ts-hosts").fill("api.shop.test");
    await page.getByRole("button", { name: "Detect from history" }).click();
    await page.getByText("Detected auth flows").waitFor({ timeout: 10000 });
    await page.waitForTimeout(500);
    await page.getByRole("button", { name: "Apply" }).last().click();
    await page.waitForTimeout(1200);
    await page.setViewportSize({ width: 1440, height: 1360 });
    await page.evaluate(() => {
      const a = document.querySelector("aside");
      if (a) a.scrollTop = 0;
    });
    await page.waitForTimeout(3800); // let the "Applied" toast fade out
    await markHeading(page, "Scope", 1);
    await markHeading(page, "Login sequence", 2);
    await markHeading(page, "Extract", 3);
    await markHeading(page, "Replace", 4);
    await markHeading(page, "Refresh", 5);
    await still(page, "profile.webp");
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
    await page.waitForTimeout(700);
    await rec.caption("");
    await rec.stop({ width: 1000 });
  } catch (e) {
    console.log("testrun.gif FAILED:", e.message);
  }
}

await context.close();
console.log("done");
