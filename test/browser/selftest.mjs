// Exercises the harness against pages served by the real foreversafe-server and
// prints the facts it observed as one RESULT line for harness_test.go to check.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { findBrowser, launch } from "./cdp.mjs";

const [, , baseURL, workDir] = process.argv;

if (!findBrowser()) {
  console.log("SKIP:no Edge, Chrome or Chromium found (set FOREVERSAFE_BROWSER to use another)");
  process.exit(0);
}

const tmpDirs = () => fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith("foreversafe-browser-"));
const out = {};

// A browser that cannot start is an error with a clear message and leaves nothing behind.
const before = tmpDirs();
try {
  await launch({ executable: "/nonexistent/browser" });
  out.badExecutable = "started?!";
} catch (e) {
  out.badExecutable = e.message;
}
out.badExecutableLeftover = tmpDirs().filter((n) => !before.includes(n)).length;

const browser = await launch();
const dir = browser.dir;
const pid = browser.child.pid;
out.browser = browser.version;

const page = await browser.newPage();
await page.goto(baseURL + "/");
out.title = await page.text("#title");

// Clicks and typing, including into a shadow root.
for (let i = 0; i < 3; i++) await page.click("#inc");
out.count = await page.text("#count");
await page.type("#name", "World");
out.hello = await page.text("#hello");
await page.type("#name", "");
out.helloAfterClear = await page.text("#hello");
await page.click("#inner"); // inside <fancy-box>'s open shadow root
out.shadowState = await page.text("#state");

// File input.
const upload = path.join(workDir, "upload.bin");
fs.writeFileSync(upload, Buffer.alloc(1234, 7));
await page.setInputFiles("#file", [upload]);
await page.waitFor(() => document.getElementById("filesize").textContent !== "");
out.fileSize = await page.text("#filesize");

// Download.
await page.click("#dl");
const dl = await browser.waitForDownload({ filename: "vault.fsv" });
out.download = { filename: dl.filename, bytes: Array.from(dl.bytes) };

// Everything the page did on its own.
await page.waitFor(() => window.__data && window.__worker && window.__blocked);
out.data = await page.evaluate(() => window.__data);
out.workerReply = await page.evaluate(() => window.__worker);
out.inlineScriptRan = await page.evaluate(() => window.__inline === 1);
await new Promise((r) => setTimeout(r, 300)); // let late console and audit events arrive
out.violations = await page.violations();
out.console = page.console.map((c) => `${c.target} ${c.type} ${c.text}`);
out.exceptions = page.exceptions.map((e) => `${e.target} ${e.text.split("\n")[0]}`);
out.requests = page.requests.map((r) => ({ target: r.target, method: r.method, url: r.url.replace(baseURL, ""), status: r.status, failed: r.failed }));

// A timeout names what it waited for and shows recent console output.
try {
  await page.waitForSelector("#does-not-exist", { timeout: 200 });
  out.timeoutMessage = "no error?!";
} catch (e) {
  out.timeoutMessage = e.message;
}
try {
  await page.evaluate(() => { throw new Error("from the page"); });
  out.evalError = "no error?!";
} catch (e) {
  out.evalError = e.message.split("\n")[0];
}

// Reload keeps working, and a second page is independent.
await page.reload();
out.countAfterReload = await page.text("#count");
const second = await browser.newPage();
await second.goto(baseURL + "/plain.html");
out.secondTitle = await second.text("h1");
out.secondRequests = second.requests.length;
await second.close();

out.screenshotBytes = await page.screenshot(path.join(workDir, "page.png"));
await page.close();
await browser.close();

out.dirRemoved = !fs.existsSync(dir);
try { process.kill(pid, 0); out.processGone = false; } catch { out.processGone = true; }
out.leftoverDirs = tmpDirs().filter((n) => !before.includes(n)).length;

process.stdout.write("RESULT:" + JSON.stringify(out) + "\n", () => process.exit(0));
