// Drives the real web app (web/) in a real browser. Modes: "normal" runs the full
// scenario; "failed" checks the error state when the Wasm module cannot load.
import { findBrowser, launch } from "./cdp.mjs";

const [, , baseURL, , mode = "normal"] = process.argv;
if (!findBrowser()) {
  console.log("SKIP:no Edge, Chrome or Chromium found (set FOREVERSAFE_BROWSER to use another)");
  process.exit(0);
}

const browser = await launch();
const page = await browser.newPage();
const out = { mode };

const settle = () => new Promise((r) => setTimeout(r, 300));
const finish = async () => {
  await settle();
  out.violations = await page.violations();
  out.exceptions = page.exceptions.map((e) => `${e.target} ${e.text.split("\n")[0]}`);
  out.consoleErrors = page.console.filter((c) => ["error", "warning"].includes(c.type)).map((c) => `${c.target} ${c.text}`);
  out.requests = page.requests.map((r) => ({ target: r.target.split(":")[0], method: r.method, url: new URL(r.url).pathname,
    status: r.status, failed: r.failed, mimeType: r.mimeType, hasBody: r.postData !== null }));
  await browser.close();
  process.stdout.write("RESULT:" + JSON.stringify(out) + "\n", () => process.exit(0));
  await new Promise(() => {}); // never fall through into the code after the call: exit happens once stdout is flushed
};

await page.goto(baseURL + "/");

if (mode === "failed") {
  out.state = await page.waitFor(() => ["ready", "failed"].includes(document.documentElement.dataset.cryptoState) && document.documentElement.dataset.cryptoState, { timeout: 30000 });
  out.badge = await page.text("#crypto-status");
  out.failureMessage = await page.text("#failure-message");
  out.failedVisible = await page.evaluate(() => !document.getElementById("module-failed").hidden);
  out.readyHidden = await page.evaluate(() => document.getElementById("module-ready").hidden);
  out.selfTestDisabled = await page.evaluate(() => document.getElementById("self-test").disabled);
  out.hasReload = await page.exists("#reload");
  await page.evaluate(() => { location.hash = "#/create"; });
  await page.waitFor(() => getComputedStyle(document.querySelector('[data-view="create"]')).display !== "none");
  out.createUnavailable = await page.evaluate(() => ({
    messageShown: getComputedStyle(document.getElementById("create-unavailable")).display !== "none",
    formShown: getComputedStyle(document.getElementById("create-form")).display !== "none",
  }));
  await finish();
}

// ---- normal mode ----
out.state = await page.waitFor(() => ["ready", "failed"].includes(document.documentElement.dataset.cryptoState) && document.documentElement.dataset.cryptoState, { timeout: 60000 });
out.badge = await page.text("#crypto-status");
out.title = await page.evaluate(() => document.title);
out.suite = {
  kem: await page.text("#suite-kem"), sig: await page.text("#suite-sig"), aead: await page.text("#suite-aead"),
  kdf: await page.text("#suite-kdf"), format: await page.text("#suite-format"),
};
out.moduleOnMainThread = await page.evaluate(() => typeof window.foreversafe);
out.logo = await page.evaluate(() => {
  const image = document.querySelector(".wds-navbar-brand img");
  const originalTheme = document.documentElement.getAttribute("data-wds-theme");
  const visible = (theme) => {
    document.documentElement.setAttribute("data-wds-theme", theme);
    const rect = image.getBoundingClientRect();
    return image.complete && image.naturalWidth > 0 && rect.width > 0 && rect.height > 0
      && getComputedStyle(image).visibility === "visible" && getComputedStyle(image).display !== "none";
  };
  const result = { src: image.getAttribute("src"), alt: image.getAttribute("alt"), light: visible("light"), dark: visible("dark") };
  if (originalTheme === null) document.documentElement.removeAttribute("data-wds-theme");
  else document.documentElement.setAttribute("data-wds-theme", originalTheme);
  return result;
});
// "Visible" means actually displayed: a class such as wds-stack can override the hidden attribute.
const visibleViews = () => [...document.querySelectorAll("[data-view]")].filter((v) => getComputedStyle(v).display !== "none").map((v) => v.dataset.view);
out.initialViews = await page.evaluate(visibleViews);
out.initialCurrent = await page.evaluate(() => document.querySelector("[data-nav][aria-current]")?.dataset.nav);
await page.evaluate(() => { location.hash = "#/status"; });
await page.waitFor(() => getComputedStyle(document.querySelector('[data-view="status"]')).display !== "none");

// Every element marked hidden must really be hidden: a component class must not override the attribute.
out.hiddenButVisible = await page.evaluate(() =>
  [...document.querySelectorAll("[hidden]")].filter((e) => getComputedStyle(e).display !== "none").map((e) => e.id || e.dataset.view || e.tagName));

// The page stays responsive while key derivation runs in the worker. A heartbeat on the
// main thread records its longest gap; a deliberate 300 ms busy loop proves it would notice.
const startHeartbeat = () => page.evaluate(() => {
  window.__hb = { last: performance.now(), max: 0, beats: 0 };
  window.__hbTimer = setInterval(() => {
    const now = performance.now();
    window.__hb.max = Math.max(window.__hb.max, now - window.__hb.last);
    window.__hb.last = now;
    window.__hb.beats++;
  }, 10);
});
const stopHeartbeat = () => page.evaluate(() => { clearInterval(window.__hbTimer); return window.__hb; });

await startHeartbeat();
await page.evaluate(() => { const end = performance.now() + 300; while (performance.now() < end); });
await new Promise((r) => setTimeout(r, 100));
out.controlGap = (await stopHeartbeat()).max;

await startHeartbeat();
await page.click("#self-test");
await page.waitFor(() => document.getElementById("self-test-result").dataset.state === "ok" || document.getElementById("self-test-result").dataset.state === "failed", { timeout: 90000 });
const hb = await stopHeartbeat();
out.selfTest = await page.evaluate(() => ({ state: document.getElementById("self-test-result").dataset.state, text: document.getElementById("self-test-result").textContent }));
out.heartbeat = { maxGap: hb.max, beats: hb.beats };
out.selfTestMs = Number(/(\d+) ms/.exec(out.selfTest.text)?.[1] ?? 0);
await page.waitFor(() => !!document.querySelector("wds-toast-container")?.shadowRoot?.querySelector(".toast"));
out.toast = await page.evaluate(() => document.querySelector("wds-toast-container").shadowRoot.querySelector(".toast").textContent.replace(/\s+/g, " ").trim());
out.selfTestButtonEnabled = await page.evaluate(() => !document.getElementById("self-test").disabled);

// The client API, through a second worker.
out.api = await page.evaluate(async () => {
  const { createClient, ApiError } = await import("/api.js");
  const c = await createClient();
  const code = (p) => p.then(() => "ok", (e) => (e instanceof ApiError ? e.code : "not an ApiError: " + e));
  const r = {};
  r.methods = c.methods.slice().sort();
  r.unknownMethod = await code(c.call("deleteEverything"));
  r.constructorIsNotAMethod = await code(c.call("constructor"));
  r.badFile = await code(c.call("unlock", { vault: new Uint8Array(3), keyFile: new Uint8Array(3), passphrase: "x" }));
  r.missingOption = await code(c.call("unlock", {}));
  const [v, bad, v2] = await Promise.allSettled([c.call("version"), c.call("verifyVault", { vault: "nope" }), c.call("version")]);
  r.parallel = [v.status, bad.status, bad.reason?.code, v2.status, v.value?.formatVersion];
  const key = await c.call("generateContactKey", { passphrase: "a passphrase of enough length" });
  r.keyFileIsUint8Array = key.keyFile instanceof Uint8Array && key.keyFile.length > 100;
  const buf = new Uint8Array(key.keyFile);
  const moved = await c.call("unlock", { vault: new Uint8Array(1), keyFile: buf, passphrase: "x" }, { transfer: [buf.buffer] }).then(() => "ok", (e) => e.code);
  r.transferred = { code: moved, detached: buf.byteLength === 0 };
  c.close();
  r.afterClose = await code(c.call("version"));
  return r;
});

// Navigation and theme.
out.routing = await page.evaluate(() => {
  const visible = () => [...document.querySelectorAll("[data-view]")].filter((v) => getComputedStyle(v).display !== "none").map((v) => v.dataset.view);
  const r = { status: visible(), statusCurrent: document.querySelector("[data-nav][aria-current]")?.dataset.nav };
  location.hash = "#/nope";
  return new Promise((resolve) => setTimeout(() => { r.unknown = visible(); resolve(r); }, 50));
});
out.routing.initial = out.initialViews;
out.routing.current = out.initialCurrent;
const themeBefore = await page.evaluate(() => document.documentElement.getAttribute("data-wds-theme"));
await page.click("#theme-toggle");
out.theme = { before: themeBefore, after: await page.evaluate(() => document.documentElement.getAttribute("data-wds-theme")) };

await finish();
