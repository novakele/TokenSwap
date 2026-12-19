/**
 * Runtime validation of the "reuse a Caido scope" feature (sdk.scopes). Run
 * after prepare.mjs has created the "Shop staging" scope. Prints PASS/FAIL for:
 *   - the scope dropdown is populated from sdk.scopes.getScopes()
 *   - picking a named scope fills the hosts (read-only) from its allowlist
 *   - the denylist shows as the Excluded line
 *
 *   CAIDO=http://127.0.0.1:8060 xvfb-run -a node scopecheck.mjs
 */
import { openCaido } from "caido-pictures";

const { context, page, go } = await openCaido();
await go("/tokenswap");
await page
  .getByText("Obtain & replace authentication tokens")
  .waitFor({ timeout: 15000 });
await page.waitForTimeout(800);

const results = [];
const check = (name, ok, detail) => {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"} — ${name}${detail ? ": " + detail : ""}`);
};

// The dropdown exists and lists the seeded scope.
const select = page.locator("#ts-scope-src");
const hasSelect = (await select.count()) > 0;
check("scope dropdown rendered", hasSelect);

if (hasSelect) {
  const optionLabels = (await select.locator("option").allTextContents()).map(
    (s) => s.trim(),
  );
  check(
    "lists the 'Shop staging' scope",
    optionLabels.some((l) => l.includes("Shop staging")),
    optionLabels.join(" | "),
  );

  // Pick the named scope by its visible label.
  const label = optionLabels.find((l) => l.includes("Shop staging"));
  await select.selectOption({ label });
  await page.waitForTimeout(600);

  const hosts = page.locator("#ts-hosts");
  const hostVal = await hosts.inputValue();
  check("hosts filled from allowlist", hostVal.includes("*.shop.test"), hostVal);
  const readonly = await hosts.getAttribute("readonly");
  check("hosts read-only while linked", readonly !== null);

  const excluded = (await page.getByText("Excluded:").count())
    ? (await page.getByText("Excluded:").first().innerText()).trim()
    : "";
  check(
    "denylist shown as Excluded",
    excluded.includes("cdn.shop.test"),
    excluded,
  );

  // Switch back to manual: hosts become editable again.
  await select.selectOption("manual");
  await page.waitForTimeout(400);
  const readonly2 = await page.locator("#ts-hosts").getAttribute("readonly");
  check("manual mode re-enables editing", readonly2 === null);
}

await context.close();
const failed = results.filter((r) => !r.ok).length;
console.log(failed === 0 ? "ALL PASS" : `${failed} FAILED`);
process.exit(failed === 0 ? 0 : 1);
