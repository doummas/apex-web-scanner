import test, { before, after } from "node:test";
import assert from "node:assert/strict";

const moduleName = process.env.PLAYWRIGHT_MODULE || "playwright";
const playwright = await import(moduleName);
const chromium = playwright.chromium || playwright.default?.chromium;
if (!chromium) throw new Error("Playwright chromium export was not found");

const base = (process.env.APEX_BASE_URL || "http://127.0.0.1:8000").replace(/\/$/, "");
const launchOptions = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE
  ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE }
  : {};

let browser;
before(async () => {
  const health = await fetch(`${base}/api/health`).catch(() => null);
  assert.ok(health && health.ok, `APEX must be running at ${base} before frontend tests start`);
  browser = await chromium.launch({ headless: true, ...launchOptions });
});
after(async () => { if (browser) await browser.close(); });

async function open(route, viewport = { width: 1440, height: 900 }) {
  const page = await browser.newPage({ viewport });
  const pageErrors = [];
  page.on("pageerror", error => pageErrors.push(error.message));
  page.on("console", message => {
    if (message.type() === "error" && !message.text().includes("Failed to load resource")) pageErrors.push(message.text());
  });
  await page.goto(`${base}/#${route}`, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("main h1", { timeout: 15_000 });
  await page.waitForTimeout(450);
  return { page, pageErrors };
}

test("dashboard renders stored APEX metrics without placeholder values", async () => {
  const { page, pageErrors } = await open("/dashboard");
  assert.match(await page.locator("main h1").innerText(), /Overview/i);
  const kpis = page.locator(".kpi-strip .kpi");
  assert.equal(await kpis.count(), 4, "the dashboard should expose four real metric cards");
  const text = await page.locator("#main").innerText();
  assert.doesNotMatch(text, /\bundefined\b|\bNaN\b|Lorem ipsum/i);
  assert.equal(await page.locator(".page-loading").count(), 0, "the dashboard must finish loading");
  assert.deepEqual(pageErrors, []);
  await page.close();
});

test("command palette, theme switch and collapsible sidebar are keyboard-accessible", async () => {
  const { page, pageErrors } = await open("/dashboard");
  await page.keyboard.press("Control+k");
  await page.waitForSelector("#cmdk:not([hidden])");
  assert.equal(await page.locator("#cmdk").isVisible(), true);
  await page.locator("#cmdkInput").fill("settings");
  assert.ok(await page.locator("#cmdkResults").innerText().then(t => /settings/i.test(t)));
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector("#cmdk")?.open);

  const beforeTheme = await page.locator("html").getAttribute("data-theme");
  await page.locator("#themeBtn").click();
  const afterTheme = await page.locator("html").getAttribute("data-theme");
  assert.notEqual(afterTheme, beforeTheme, "the theme control must switch themes");
  await page.locator("#themeBtn").click();

  const beforeCollapse = await page.evaluate(() => document.body.classList.contains("sidebar-collapsed"));
  await page.locator("#collapseBtn").click();
  const afterCollapse = await page.evaluate(() => document.body.classList.contains("sidebar-collapsed"));
  assert.notEqual(afterCollapse, beforeCollapse, "the sidebar control must toggle the collapsed state");
  assert.deepEqual(pageErrors, []);
  await page.close();
});

test("findings search filters recorded rows and restores them", async () => {
  const { page, pageErrors } = await open("/findings");
  await page.waitForSelector("#gq");
  const rows = page.locator("#gResults tbody tr");
  const initial = await rows.count();
  if (initial === 0) {
    assert.match(await page.locator("#gResults").innerText(), /No findings/i);
  } else {
    const firstTitle = (await page.locator("#gResults tbody tr a").first().innerText()).trim();
    await page.locator("#gq").fill(firstTitle);
    await page.waitForTimeout(250);
    const filtered = await rows.count();
    assert.ok(filtered > 0 && filtered <= initial, "a matching search must return a bounded non-empty result set");
    await page.locator("#gq").fill("");
    await page.waitForTimeout(250);
    assert.equal(await rows.count(), initial, "clearing the search must restore the recorded rows");
  }
  assert.deepEqual(pageErrors, []);
  await page.close();
});

test("sitemap tree and graph both render from stored application inventory", async (t) => {
  const scans = await fetch(`${base}/api/scans`).then(r => r.json());
  let mapped = null;
  for (const scan of scans) {
    const response = await fetch(`${base}/api/scans/${encodeURIComponent(scan.id)}/application`);
    if (!response.ok) continue;
    const app = await response.json();
    if (app?.pages?.length) { mapped = scan; break; }
  }
  if (!mapped) return t.skip("No stored application graph in this database");

  const { page, pageErrors } = await open(`/surface/${encodeURIComponent(mapped.id)}`);
  await page.getByRole("button", { name: "Sitemap", exact: true }).click();
  await page.waitForSelector(".sitetree");
  assert.ok(await page.locator(".sitetree li").count() > 0, "the sitemap tree must contain stored page rows");
  await page.locator("#am-view button[data-view=graph]").click();
  await page.waitForSelector(".sitemap-graph svg");
  assert.ok(await page.locator(".sitemap-graph svg circle").count() > 0, "graph mode must draw stored nodes");
  await page.locator("#am-view button[data-view=tree]").click();
  await page.waitForSelector(".sitetree");
  await page.locator("#am-q").fill("user-that-does-not-exist");
  await page.waitForTimeout(250);
  assert.match(await page.locator(".sitemap-meta").innerText(), /0 of/i);
  assert.deepEqual(pageErrors, []);
  await page.close();
});

test("mobile routes have no horizontal document overflow", async () => {
  for (const route of ["/dashboard", "/findings", "/reports", "/modules", "/settings"]) {
    const { page, pageErrors } = await open(route, { width: 390, height: 844 });
    const dims = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, viewport: innerWidth }));
    assert.ok(dims.scroll <= dims.viewport + 1, `${route} overflows horizontally at 390px (${dims.scroll}px > ${dims.viewport}px)`);
    assert.deepEqual(pageErrors, []);
    await page.close();
  }
});

test("module control centre renders backend execution kinds and filters honestly", async () => {
  const { page, pageErrors } = await open("/modules");
  assert.match(await page.locator("main h1").innerText(), /Module control/i);
  await page.waitForSelector("#mtable table tbody tr");
  const rows = page.locator("#mtable table tbody tr");
  const initial = await rows.count();
  assert.ok(initial >= 10, "the module catalogue should contain the backend modules");
  const text = await page.locator("#main").innerText();
  assert.doesNotMatch(text, /\bundefined\b|\bNaN\b/i);
  assert.match(text, /offline configuration review/i);
  assert.match(text, /Catalogue tests are not functional scanners/i);
  await page.locator("#mk").selectOption("live web");
  await page.waitForTimeout(150);
  const filtered = await page.locator("#mtable table tbody tr").count();
  assert.ok(filtered > 0 && filtered < initial, "execution-kind filtering must reduce the rows");
  await page.locator("#mq").fill("module-that-does-not-exist");
  await page.waitForTimeout(150);
  assert.match(await page.locator("#mtable").innerText(), /No modules match this filter/i);
  assert.deepEqual(pageErrors, []);
  await page.close();
});

test("report centre exposes section controls and server-persisted profiles", async () => {
  const name = `ui-qa-${Date.now()}`;
  const created = await fetch(`${base}/api/report-profiles`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, template: "executive", format: "html", sections: ["summary", "findings"],
      filters: { severity: "high" }, branding: { organization: "UI QA Org" }, include_evidence: false })
  }).then(r => r.json());
  assert.ok(created.id, "the test profile should be created by the APEX API");
  try {
    const { page, pageErrors } = await open("/reports");
    await page.waitForSelector("#rsecs input[type=checkbox]");
    assert.ok(await page.locator("#rsecs input[type=checkbox]").count() >= 20, "all report sections should be selectable");
    await page.locator("#rsecAll").click();
    assert.equal(await page.locator("#rsecs input:checked").count(), await page.locator("#rsecs input[type=checkbox]").count());
    await page.locator("#rsecNone").click();
    assert.equal(await page.locator("#rsecs input:checked").count(), 0);
    await page.waitForFunction(() => document.querySelectorAll("#rl option").length > 1);
    await page.selectOption("#rl", created.id);
    await page.waitForTimeout(150);
    assert.equal(await page.locator("#rbo").inputValue(), "UI QA Org");
    assert.equal(await page.locator("#rt").inputValue(), "executive");
    assert.equal(await page.locator("#rev").isChecked(), false);
    const checked = await page.locator("#rsecs input:checked").evaluateAll(boxes => boxes.map(b => b.value));
    assert.deepEqual(checked.sort(), ["findings", "summary"]);
    assert.deepEqual(pageErrors, []);
    await page.close();
  } finally {
    await fetch(`${base}/api/report-profiles/${created.id}`, { method: "DELETE" }).catch(() => {});
  }
});
