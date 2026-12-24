// A minimal Chrome DevTools Protocol driver for headless Edge or Chromium. It has
// no dependencies: Node's global WebSocket is enough. It exists so every web
// feature can be checked in a real browser, with the facts that matter for this
// project captured automatically: CSP violations, console errors, uncaught
// exceptions and every network request (including those made by Web Workers).
//
//   const browser = await launch();          // null if no browser is installed
//   const page = await browser.newPage();
//   await page.goto("http://127.0.0.1:8080/");
//   await page.click("#create");
//   await page.close(); await browser.close();

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Returns the path of an installed Edge, Chrome or Chromium, or null. FOREVERSAFE_BROWSER sets a path, or "off" to find none. */
export function findBrowser() {
  if (process.env.FOREVERSAFE_BROWSER === "off") return null; // forces the "no browser" path
  const candidates = [];
  if (process.env.FOREVERSAFE_BROWSER) candidates.push(process.env.FOREVERSAFE_BROWSER);
  const home = os.homedir();
  const playwrightShells = (cache) => {
    for (const d of safeReaddir(cache).filter((n) => n.startsWith("chromium_headless_shell-")).sort().reverse()) {
      for (const sub of safeReaddir(path.join(cache, d))) candidates.push(path.join(cache, d, sub, "chrome-headless-shell"));
    }
  };
  if (process.platform === "darwin") {
    candidates.push(
      "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
      "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      "/Applications/Chromium.app/Contents/MacOS/Chromium",
    );
    playwrightShells(path.join(home, "Library/Caches/ms-playwright"));
  } else if (process.platform === "win32") {
    for (const base of [process.env["ProgramFiles(x86)"], process.env.ProgramFiles, process.env.LOCALAPPDATA]) {
      if (!base) continue;
      candidates.push(path.join(base, "Microsoft/Edge/Application/msedge.exe"), path.join(base, "Google/Chrome/Application/chrome.exe"));
    }
  } else {
    for (const name of ["microsoft-edge", "microsoft-edge-stable", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"]) {
      const r = spawnSync("which", [name], { encoding: "utf8" });
      if (r.status === 0) candidates.push(r.stdout.trim());
    }
    playwrightShells(path.join(home, ".cache/ms-playwright"));
  }
  return candidates.find((c) => c && fs.existsSync(c)) ?? null;
}

function safeReaddir(dir) {
  try { return fs.readdirSync(dir); } catch { return []; }
}

class Connection {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 0;
    this.pending = new Map();
    this.listeners = new Set();
    this.closed = false;
    ws.onmessage = (e) => {
      const m = JSON.parse(e.data);
      if (m.id !== undefined) {
        const p = this.pending.get(m.id);
        if (!p) return;
        this.pending.delete(m.id);
        if (m.error) p.reject(new Error(`${p.method}: ${m.error.message}`));
        else p.resolve(m.result);
      } else {
        for (const l of this.listeners) l(m);
      }
    };
    ws.onclose = () => {
      this.closed = true;
      for (const p of this.pending.values()) p.reject(new Error(`${p.method}: connection closed`));
      this.pending.clear();
    };
  }
  send(method, params = {}, sessionId) {
    if (this.closed) return Promise.reject(new Error(`${method}: connection closed`));
    const id = ++this.nextId;
    const msg = { id, method, params };
    if (sessionId) msg.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, method });
      this.ws.send(JSON.stringify(msg));
    });
  }
  on(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
}

/**
 * Starts a headless browser with a throwaway profile. Returns null when no
 * browser is installed so callers can skip instead of fail.
 */
export async function launch({ executable = findBrowser(), extraArgs = [] } = {}) {
  if (!executable) return null;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "foreversafe-browser-"));
  const downloadDir = path.join(dir, "downloads");
  fs.mkdirSync(downloadDir);
  const args = [
    "--headless=new", "--remote-debugging-port=0", `--user-data-dir=${path.join(dir, "profile")}`,
    "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync",
    "--disable-background-networking", "--disable-component-update", "--disable-default-apps",
    "--mute-audio", "--hide-scrollbars", "--window-size=1280,900", ...extraArgs, "about:blank",
  ];
  const child = spawn(executable, args, { stdio: "ignore" });
  let exited = false;
  let spawnError = null;
  child.on("exit", () => { exited = true; });
  child.on("error", (e) => { spawnError = e; exited = true; });
  const cleanup = () => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });

  try {
    const portFile = path.join(dir, "profile", "DevToolsActivePort");
    let endpoint;
    for (let i = 0; i < 300 && !endpoint; i++) {
      if (exited) throw new Error(spawnError ? `cannot start ${executable}: ${spawnError.message}` : "the browser exited during startup");
      try {
        const [port, wsPath] = fs.readFileSync(portFile, "utf8").trim().split("\n");
        if (port && wsPath) endpoint = `ws://127.0.0.1:${port}${wsPath}`;
      } catch { /* not written yet */ }
      if (!endpoint) await sleep(50);
    }
    if (!endpoint) throw new Error("the browser did not open a DevTools port");
    const ws = new WebSocket(endpoint);
    await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = () => reject(new Error("cannot connect to the browser")); });
    const browser = new Browser(new Connection(ws), child, () => exited, dir, downloadDir, cleanup);
    await browser.init();
    return browser;
  } catch (err) {
    child.kill("SIGKILL");
    cleanup();
    throw err;
  }
}

export class Browser {
  constructor(conn, child, hasExited, dir, downloadDir, cleanup) {
    Object.assign(this, { conn, child, hasExited, dir, downloadDir, cleanup });
    this.downloads = [];
    this.pages = new Set();
  }
  async init() {
    this.conn.on((m) => {
      if (m.method === "Browser.downloadWillBegin") {
        this.downloads.push({ guid: m.params.guid, filename: m.params.suggestedFilename, url: m.params.url, state: "inProgress" });
      } else if (m.method === "Browser.downloadProgress") {
        const d = this.downloads.find((x) => x.guid === m.params.guid);
        if (d) d.state = m.params.state;
      }
    });
    await this.conn.send("Browser.setDownloadBehavior", { behavior: "allowAndName", downloadPath: this.downloadDir, eventsEnabled: true });
    this.version = (await this.conn.send("Browser.getVersion")).product;
  }
  async newPage() {
    const { targetId } = await this.conn.send("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await this.conn.send("Target.attachToTarget", { targetId, flatten: true });
    const page = new Page(this, targetId, sessionId);
    await page.init();
    this.pages.add(page);
    return page;
  }
  /** Waits for a download to finish and returns { filename, path, bytes }. */
  async waitForDownload({ timeout = 10000, filename } = {}) {
    const start = Date.now();
    while (Date.now() - start < timeout) {
      for (const d of this.downloads) {
        if (d.state === "completed" && !d.taken && (!filename || d.filename === filename)) {
          d.taken = true;
          const file = path.join(this.downloadDir, d.guid);
          return { filename: d.filename, path: file, bytes: new Uint8Array(fs.readFileSync(file)) };
        }
      }
      await sleep(50);
    }
    throw new Error(`no download completed within ${timeout} ms`);
  }
  async close() {
    try { await this.conn.send("Browser.close"); } catch { /* already gone */ }
    for (let i = 0; i < 100 && !this.hasExited(); i++) await sleep(50);
    if (!this.hasExited()) this.child.kill("SIGKILL");
    for (let i = 0; i < 40 && !this.hasExited(); i++) await sleep(50);
    this.cleanup();
  }
}

// Injected before any page script (and so exempt from the page's CSP): a deep
// selector that pierces open shadow roots, and a record of CSP violations.
const PAGE_HELPERS = `(() => {
  const q = (sel, root = document) => {
    const hit = root.querySelector(sel);
    if (hit) return hit;
    for (const el of root.querySelectorAll("*")) {
      if (el.shadowRoot) { const h = q(sel, el.shadowRoot); if (h) return h; }
    }
    return null;
  };
  const qa = (sel, root = document, out = []) => {
    out.push(...root.querySelectorAll(sel));
    for (const el of root.querySelectorAll("*")) if (el.shadowRoot) qa(sel, el.shadowRoot, out);
    return out;
  };
  Object.defineProperty(window, "__t", { value: { q, qa }, configurable: true });
  window.__csp = [];
  window.addEventListener("securitypolicyviolation", (e) =>
    window.__csp.push(e.effectiveDirective + ": " + (e.blockedURI || "inline") + (e.sourceFile ? " at " + e.sourceFile + ":" + e.lineNumber : "")));
})();`;

export class Page {
  constructor(browser, targetId, sessionId) {
    this.browser = browser;
    this.conn = browser.conn;
    this.targetId = targetId;
    this.sessionId = sessionId;
    this.children = new Map(); // worker and other child sessions: sessionId -> target description
    this.console = [];         // { target, type, text }
    this.exceptions = [];      // { target, text }
    this.logs = [];            // browser log entries: { target, source, level, text }
    this.auditViolations = []; // CSP issues reported by the Audits domain
    this.requests = [];        // { target, url, method, type, status, mimeType, failed, blockedReason, postData }
    this.dialogs = [];
    this.byRequest = new Map();
  }

  send(method, params = {}, sessionId = this.sessionId) { return this.conn.send(method, params, sessionId); }

  async init() {
    this.conn.on((m) => this.#onEvent(m));
    await Promise.all([
      this.send("Page.enable"), this.send("Runtime.enable"), this.send("Network.enable"),
      this.send("Log.enable"), this.send("Audits.enable"),
    ]);
    await this.send("Page.addScriptToEvaluateOnNewDocument", { source: PAGE_HELPERS });
    await this.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
  }

  async #initChild(sessionId, info) {
    this.children.set(sessionId, info);
    try {
      await Promise.all([
        this.send("Runtime.enable", {}, sessionId), this.send("Network.enable", {}, sessionId), this.send("Log.enable", {}, sessionId),
      ]);
    } finally {
      await this.send("Runtime.runIfWaitingForDebugger", {}, sessionId).catch(() => {});
    }
  }

  #targetName(sessionId) {
    const c = this.children.get(sessionId);
    return c ? `${c.type}:${c.url}` : "page";
  }

  #onEvent(m) {
    if (m.method === "Target.attachedToTarget" && m.sessionId === this.sessionId) {
      this.#initChild(m.params.sessionId, m.params.targetInfo).catch(() => {});
      return;
    }
    if (m.sessionId !== this.sessionId && !this.children.has(m.sessionId)) return;
    const target = this.#targetName(m.sessionId);
    const p = m.params ?? {};
    switch (m.method) {
      case "Runtime.consoleAPICalled":
        this.console.push({ target, type: p.type, text: p.args.map((a) => a.value ?? a.description ?? "").join(" ") });
        break;
      case "Runtime.exceptionThrown":
        this.exceptions.push({ target, text: p.exceptionDetails.exception?.description ?? p.exceptionDetails.text });
        break;
      case "Log.entryAdded":
        this.logs.push({ target, source: p.entry.source, level: p.entry.level, text: p.entry.text });
        break;
      case "Audits.issueAdded":
        if (p.issue.code === "ContentSecurityPolicyIssue") {
          const d = p.issue.details.contentSecurityPolicyIssueDetails;
          this.auditViolations.push(`${d.violatedDirective}: ${d.blockedURL || "inline"}`);
        }
        break;
      case "Network.requestWillBeSent": {
        // data: URLs (for example a select's arrow) never leave the browser, so they are not network requests.
        if (p.request.url.startsWith("data:")) break;
        const r = { target, url: p.request.url, method: p.request.method, type: p.type, postData: p.request.postData ?? null,
          status: null, mimeType: null, failed: false, blockedReason: null, headers: p.request.headers };
        this.byRequest.set(p.requestId, r);
        this.requests.push(r); // requests the browser blocks before sending, such as by CSP, appear in violations() instead
        if (p.request.hasPostData && r.postData === null) {
          this.send("Network.getRequestPostData", { requestId: p.requestId }, m.sessionId).then((x) => { r.postData = x.postData; }).catch(() => {});
        }
        break;
      }
      case "Network.responseReceived": {
        const r = this.byRequest.get(p.requestId);
        if (r) { r.status = p.response.status; r.mimeType = p.response.mimeType; r.responseHeaders = p.response.headers; }
        break;
      }
      case "Network.loadingFailed": {
        const r = this.byRequest.get(p.requestId);
        if (r) { r.failed = true; r.error = p.errorText; r.blockedReason = p.blockedReason ?? null; }
        break;
      }
      case "Page.javascriptDialogOpening":
        this.dialogs.push({ type: p.type, message: p.message });
        this.send("Page.handleJavaScriptDialog", { accept: true }).catch(() => {});
        break;
    }
  }

  #waitEvent(method, timeout = 15000) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { off(); reject(new Error(`timed out waiting for ${method}`)); }, timeout);
      const off = this.conn.on((m) => {
        if (m.method === method && m.sessionId === this.sessionId) { clearTimeout(timer); off(); resolve(m.params); }
      });
    });
  }

  async goto(url, { timeout = 15000 } = {}) {
    const loaded = this.#waitEvent("Page.loadEventFired", timeout);
    const r = await this.send("Page.navigate", { url });
    if (r.errorText) throw new Error(`navigation to ${url} failed: ${r.errorText}`);
    await loaded;
  }

  async reload({ timeout = 15000 } = {}) {
    const loaded = this.#waitEvent("Page.loadEventFired", timeout);
    await this.send("Page.reload");
    await loaded;
  }

  /** Evaluates a function (with JSON-serialisable arguments) or an expression in the page; awaits promises. */
  async evaluate(fn, ...args) {
    const expression = typeof fn === "function" ? `(${fn.toString()})(...${JSON.stringify(args)})` : fn;
    const r = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (r.exceptionDetails) {
      const d = r.exceptionDetails;
      throw new Error(`evaluate failed: ${d.exception?.description ?? d.text}`);
    }
    return r.result.value;
  }

  /** Polls until fn (a function or expression) returns something truthy, and returns it. */
  async waitFor(fn, { timeout = 10000, interval = 50, args = [], description } = {}) {
    const start = Date.now();
    let last;
    while (Date.now() - start < timeout) {
      try {
        last = await this.evaluate(fn, ...args);
        if (last) return last;
      } catch (e) { last = e; }
      await sleep(interval);
    }
    const tail = this.console.slice(-5).map((c) => `${c.type}: ${c.text}`).join("\n  ");
    const what = description ?? (typeof fn === "function" ? fn.toString().slice(0, 120) : fn);
    throw new Error(`timed out after ${timeout} ms waiting for ${what}` +
      (last instanceof Error ? `\n  last error: ${last.message}` : "") + (tail ? `\n  recent console:\n  ${tail}` : ""));
  }

  /** Waits for a selector (searching open shadow roots too) to match. */
  waitForSelector(selector, opts) {
    return this.waitFor((s) => !!window.__t.q(s), { ...opts, args: [selector], description: `selector ${selector}` });
  }

  exists(selector) { return this.evaluate((s) => !!window.__t.q(s), selector); }
  text(selector) { return this.evaluate((s) => window.__t.q(s)?.textContent ?? null, selector); }
  value(selector) { return this.evaluate((s) => window.__t.q(s)?.value ?? null, selector); }

  async click(selector, { timeout = 10000 } = {}) {
    await this.waitForSelector(selector, { timeout });
    const pos = await this.evaluate((s) => {
      const el = window.__t.q(s);
      el.scrollIntoView({ block: "center", inline: "center" });
      const r = el.getBoundingClientRect();
      const x = r.x + r.width / 2, y = r.y + r.height / 2;
      // A click lands on whatever is on top. Report it when that is not the target (or its shadow host
      // chain), so a toast or overlay covering a button fails the test the way it would fail a person.
      const hit = document.elementFromPoint(x, y);
      let reaches = false;
      for (let n = el; n && !reaches; n = n.getRootNode()?.host ?? null) reaches = n === hit || n.contains(hit);
      const describe = (e) => e ? e.tagName.toLowerCase() + (e.id ? "#" + e.id : "") + (e.className && typeof e.className === "string" ? "." + e.className.split(" ")[0] : "") : "nothing";
      return { x, y, disabled: el.disabled === true, covered: reaches ? null : describe(hit) };
    }, selector);
    if (pos.disabled) throw new Error(`cannot click ${selector}: it is disabled`);
    if (pos.covered) throw new Error(`cannot click ${selector}: ${pos.covered} is on top of it at that point`);
    const base = { x: pos.x, y: pos.y, button: "left", clickCount: 1 };
    await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: pos.x, y: pos.y });
    await this.send("Input.dispatchMouseEvent", { ...base, type: "mousePressed" });
    await this.send("Input.dispatchMouseEvent", { ...base, type: "mouseReleased" });
  }

  /** Focuses an input, replaces its contents with text and fires input events. */
  async type(selector, text, { timeout = 10000 } = {}) {
    await this.waitForSelector(selector, { timeout });
    await this.evaluate((s) => { const el = window.__t.q(s); el.scrollIntoView({ block: "center" }); el.focus(); el.select?.(); }, selector);
    if (text === "") await this.press("Backspace");
    else await this.send("Input.insertText", { text });
  }

  /** Chooses an option of a <select> and fires the events a person's choice would. */
  async select(selector, value) {
    await this.waitForSelector(selector);
    const ok = await this.evaluate((s, v) => {
      const el = window.__t.q(s);
      if (![...el.options].some((o) => o.value === v)) return false;
      el.value = v;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      return true;
    }, selector, value);
    if (!ok) throw new Error(`${selector} has no option ${JSON.stringify(value)}`);
  }

  async press(key) {
    const codes = { Enter: 13, Tab: 9, Escape: 27, Backspace: 8 };
    const k = { key, code: key, windowsVirtualKeyCode: codes[key] ?? 0, nativeVirtualKeyCode: codes[key] ?? 0 };
    await this.send("Input.dispatchKeyEvent", { type: "keyDown", ...k, text: key === "Enter" ? "\r" : undefined });
    await this.send("Input.dispatchKeyEvent", { type: "keyUp", ...k });
  }

  /** Sets the files of an <input type=file>. */
  async setInputFiles(selector, files) {
    await this.waitForSelector(selector);
    const r = await this.send("Runtime.evaluate", { expression: `window.__t.q(${JSON.stringify(selector)})`, returnByValue: false });
    await this.send("DOM.setFileInputFiles", { files, objectId: r.result.objectId });
  }

  async screenshot(file) {
    const { data } = await this.send("Page.captureScreenshot", { format: "png" });
    const bytes = Buffer.from(data, "base64");
    fs.writeFileSync(file, bytes);
    return bytes.length;
  }

  /** CSP violations seen so far: from the Audits domain and from in-page securitypolicyviolation events. */
  async violations() {
    const inPage = await this.evaluate(() => window.__csp ?? []).catch(() => []);
    return [...this.auditViolations, ...inPage];
  }

  async close() {
    this.browser.pages.delete(this);
    await this.conn.send("Target.closeTarget", { targetId: this.targetId }).catch(() => {});
  }
}
