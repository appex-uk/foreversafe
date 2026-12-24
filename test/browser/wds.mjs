// Drives the vendored WDS components in a real browser under the production
// server's strict CSP and reports what it observed for wds_test.go.
import { findBrowser, launch } from "./cdp.mjs";

const [, , baseURL] = process.argv;
if (!findBrowser()) {
  console.log("SKIP:no Edge, Chrome or Chromium found (set FOREVERSAFE_BROWSER to use another)");
  process.exit(0);
}

const browser = await launch();
const page = await browser.newPage();
const out = {};

await page.goto(baseURL + "/");
out.defined = await page.waitFor(() =>
  !!(customElements.get("wds-modal") && customElements.get("wds-drawer") && customElements.get("wds-toast-container")));

// Constructable stylesheets, no <style> elements, in every shadow-DOM component.
out.shadowChecks = {};
await page.click("#show-toast"); // creates the toast container
await page.waitFor(() => !!document.querySelector("wds-toast-container")?.shadowRoot?.querySelector(".toast"));
out.shadowChecks = await page.evaluate(() => {
  const r = {};
  for (const [name, el] of [["wds-modal", document.getElementById("m")], ["wds-drawer", document.getElementById("d")],
    ["wds-toast-container", document.querySelector("wds-toast-container")]]) {
    r[name] = { sheets: el.shadowRoot.adoptedStyleSheets.length, styles: el.shadowRoot.querySelectorAll("style").length };
  }
  return r;
});

const dialogInfo = (hostSelector) => page.evaluate((sel) => {
  const host = document.querySelector(sel);
  const dlg = host.shadowRoot.querySelector("dialog");
  const cs = getComputedStyle(dlg);
  const rect = dlg.getBoundingClientRect();
  let backdrop = "";
  try { backdrop = getComputedStyle(dlg, "::backdrop").backgroundColor; } catch { /* unsupported */ }
  return {
    open: dlg.open, display: cs.display, direction: cs.flexDirection, boxShadow: cs.boxShadow, radius: cs.borderTopLeftRadius,
    width: rect.width, height: rect.height, left: rect.left, right: rect.right, viewW: innerWidth, viewH: innerHeight,
    backdrop, bodyPad: getComputedStyle(dlg.querySelector(".body")).paddingTop,
    headerBorder: getComputedStyle(dlg.querySelector(".header")).borderBottomWidth,
  };
}, hostSelector);

// Modal: opens, is styled, closes through a [data-wds-close] button in the light DOM.
await page.click("#open-modal");
await page.waitFor(() => document.getElementById("m").shadowRoot.querySelector("dialog").open);
out.modal = await dialogInfo("#m");
await page.click("#m-cancel");
out.modalClosed = await page.waitFor(() => !document.getElementById("m").shadowRoot.querySelector("dialog").open);

// Drawer.
await page.click("#open-drawer");
await page.waitFor(() => document.getElementById("d").shadowRoot.querySelector("dialog").open);
out.drawer = await dialogInfo("#d");
await page.evaluate(() => document.getElementById("d").close());
out.drawerClosed = await page.waitFor(() => !document.getElementById("d").shadowRoot.querySelector("dialog").open);

// Toast.
out.toast = await page.evaluate(() => {
  const t = document.querySelector("wds-toast-container").shadowRoot.querySelector(".toast");
  const cs = getComputedStyle(t);
  return { text: t.textContent.replace(/\s+/g, " ").trim(), boxShadow: cs.boxShadow, display: cs.display,
    border: cs.borderLeftWidth, background: cs.backgroundColor };
});

// WDS.confirm: confirm, cancel and Escape.
const ask = async (finish) => {
  await page.click("#ask");
  await page.waitFor(() => !!document.querySelector('wds-modal[heading="Delete item?"]')?.shadowRoot?.querySelector("dialog")?.open);
  const info = await dialogInfo('wds-modal[heading="Delete item?"]');
  await finish();
  await page.waitFor(() => document.getElementById("answer").textContent !== "" && !document.querySelector('wds-modal[heading="Delete item?"]'));
  const answer = await page.text("#answer");
  await page.evaluate(() => { document.getElementById("answer").textContent = ""; });
  return { info, answer };
};
const yes = await ask(() => page.click('wds-modal[heading="Delete item?"] .wds-btn--danger'));
out.confirmDialog = yes.info;
out.answerConfirm = yes.answer;
out.answerCancel = (await ask(() => page.click('wds-modal[heading="Delete item?"] .wds-btn--secondary'))).answer;
out.answerEscape = (await ask(() => page.press("Escape"))).answer;

// Theme bootstrap: an external blocking script applies the saved choice before first paint.
await page.evaluate(() => localStorage.setItem("wds-theme", "dark"));
await page.reload();
await page.waitFor(() => !!customElements.get("wds-modal"));
out.themeAfterReload = await page.evaluate(() => document.documentElement.getAttribute("data-wds-theme"));
await page.evaluate(() => WDS.theme.set("light"));
out.themeToggled = await page.evaluate(() => document.documentElement.getAttribute("data-wds-theme"));

await new Promise((r) => setTimeout(r, 300)); // late console and audit events
out.violations = await page.violations();
out.exceptions = page.exceptions.map((e) => e.text);
out.consoleErrors = page.console.filter((c) => ["error", "warning"].includes(c.type)).map((c) => c.text);
out.requests = page.requests.map((r) => ({ method: r.method, url: new URL(r.url).pathname, status: r.status, failed: r.failed }));

// Negative control: the old shadow-DOM <style> pattern is blocked and reported.
const legacy = await browser.newPage();
await legacy.goto(baseURL + "/legacy.html");
await legacy.waitFor(() => !!customElements.get("legacy-card"));
await new Promise((r) => setTimeout(r, 300));
out.legacyViolations = await legacy.violations();
out.legacyStyled = await legacy.evaluate(() => getComputedStyle(document.querySelector("legacy-card")).display === "block");

await browser.close();
process.stdout.write("RESULT:" + JSON.stringify(out) + "\n", () => process.exit(0));
