// Loads the app from a site that was (or was not) tampered with and reports what a person would see.
import { findBrowser, launch } from "./cdp.mjs";

const [, , baseURL] = process.argv;
if (!findBrowser()) {
  console.log("SKIP:no Edge, Chrome or Chromium found (set FOREVERSAFE_BROWSER to use another)");
  process.exit(0);
}

const browser = await launch();
const page = await browser.newPage();
await page.goto(baseURL + "/");
const settled = () => document.documentElement.dataset.cryptoState === "ready" || document.documentElement.dataset.cryptoState === "failed"
  || !document.getElementById("integrity-failure").hidden;
await page.waitFor(settled, { timeout: 30000 });
// Give a second failure (for example a module after the first) time to be reported.
await new Promise((r) => setTimeout(r, 1500));

const out = await page.evaluate(() => ({
  state: document.documentElement.dataset.cryptoState ?? null,
  bannerShown: getComputedStyle(document.getElementById("integrity-failure")).display !== "none",
  problems: [...document.querySelectorAll("#integrity-problems li")].map((li) => li.textContent),
  detail: document.getElementById("crypto-detail").textContent,
  appStarted: document.getElementById("crypto-status").textContent !== "Loading" || document.documentElement.dataset.cryptoState !== undefined,
  guardRan: typeof globalThis.foreversafeIntegrity !== "undefined",
  createFormShown: getComputedStyle(document.getElementById("create-form")).display !== "none",
}));
out.requests = page.requests.map((r) => ({ url: new URL(r.url).pathname, status: r.status, failed: r.failed }));
out.violations = await page.violations();
await browser.close();
process.stdout.write("RESULT:" + JSON.stringify(out) + "\n", () => process.exit(0));
