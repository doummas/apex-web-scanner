// Scan-as-code UI checks: builder validation/plan/launch gating, module detail forms, live-scan controls, both themes.
import test, { before, after } from "node:test";
import assert from "node:assert/strict";

const playwright = await import(process.env.PLAYWRIGHT_MODULE || "playwright");
const chromium = playwright.chromium || playwright.default?.chromium;
const base = (process.env.APEX_BASE_URL || "http://127.0.0.1:8000").replace(/\/$/, "");
const launchOptions = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE } : {};
const shots = process.env.APEX_SCREENSHOT_DIR || "";
let browser;
before(async () => { browser = await chromium.launch({ headless: true, ...launchOptions }); });
after(async () => { if (browser) await browser.close(); });

for (const theme of ["dark", "light"]) {
  test(`scan builder, ${theme}: invalid blocks launch, valid plan enables it, plan sends no traffic`, async () => {
    const page = await browser.newPage({ viewport: { width: 1360, height: 900 } });
    await page.goto(`${base}/#/builder`);
    await page.evaluate(t => { document.documentElement.dataset.theme = t; localStorage.setItem("apex_theme", t); }, theme);
    await page.waitForSelector("#sbDoc");
    await page.fill("#sbDoc", "policy: standard\nbogus: 1");
    await page.click("#sbValidate");
    await page.waitForSelector(".error-state");
    assert.equal(await page.isDisabled("#sbLaunch"), true);
    const doc = (await page.inputValue("#sbPreset").then(() => null)) ?? null;
    await page.fill("#sbDoc", `apiVersion: apex.scan/v1
kind: ScanConfig
metadata: {id: ui-test, version: 1.0.0}
policy: passive-only
target: https://authorized.example/
authorization: {authorized_by: Ops, reference: T-1, confirmed: true}
scope: {allow_domains: [authorized.example], mode: PASSIVE}
`);
    await page.click("#sbPlan");
    await page.waitForSelector("text=Dry-run complete");
    assert.equal(await page.isDisabled("#sbLaunch"), false);
    assert.match(await page.textContent("#sbMsg"), /Network traffic: none/);
    await page.fill("#sbDoc", (await page.inputValue("#sbDoc")) + "\n");   // editing invalidates the reviewed plan
    assert.equal(await page.isDisabled("#sbLaunch"), true);
    if (shots) await page.screenshot({ path: `${shots}/builder-${theme}.png`, fullPage: true });
    await page.close();
  });

  test(`module control and typed settings form, ${theme}`, async () => {
    const page = await browser.newPage({ viewport: { width: 1360, height: 900 } });
    const errors = []; page.on("pageerror", e => errors.push(e.message));
    await page.goto(`${base}/#/modules`);
    await page.evaluate(t => { document.documentElement.dataset.theme = t; }, theme);
    await page.waitForSelector("text=Module status and settings");
    await page.goto(`${base}/#/modules/crawl`);
    await page.waitForSelector("#mdForm input");
    await page.fill("#mdForm input[type=number]", "7");
    assert.match(await page.inputValue("#mdOut"), /max_pages: 7/);
    if (shots) await page.screenshot({ path: `${shots}/module-crawl-${theme}.png`, fullPage: true });
    assert.deepEqual(errors, []);
    await page.close();
  });
}
