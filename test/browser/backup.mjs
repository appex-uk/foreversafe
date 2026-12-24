// Backup prompts, vault export, and importing vault files (including older and diverging copies).
import fs from "node:fs";
import path from "node:path";
import { findBrowser, launch } from "./cdp.mjs";

const [, , baseURL, workDir] = process.argv;
if (!findBrowser()) {
  console.log("SKIP:no Edge, Chrome or Chromium found (set FOREVERSAFE_BROWSER to use another)");
  process.exit(0);
}

const browser = await launch();
const page = await browser.newPage();
const out = {};
const PASS = "correct horse battery staple";
const ready = () => page.waitFor(() => document.documentElement.dataset.cryptoState === "ready", { timeout: 60000 });
const go = (name) => page.evaluate((n) => { location.hash = `#/${n}`; }, name);
const viewShown = (name) => page.waitFor((n) => getComputedStyle(document.querySelector(`[data-view="${n}"]`)).display !== "none", { args: [name] });
const shown = (id) => page.evaluate((i) => getComputedStyle(document.getElementById(i)).display !== "none", id);
const text = (id) => page.evaluate((i) => document.getElementById(i).textContent.replace(/\s+/g, " ").trim(), id);
const toasts = () => page.evaluate(() => [...document.querySelectorAll("wds-toast-container")].flatMap((c) => [...c.shadowRoot.querySelectorAll(".toast")].map((t) => t.textContent.replace(/\s+/g, " ").trim())));
const waitToast = (needle) => page.waitFor((n) => [...document.querySelectorAll("wds-toast-container")].some((c) => [...c.shadowRoot.querySelectorAll(".toast")].some((t) => t.textContent.includes(n))), { args: [needle], description: `toast ${needle}` });
const modalOpen = () => page.waitFor(() => !!document.querySelector("wds-modal[heading]")?.shadowRoot?.querySelector("dialog")?.open);
const modalGone = () => page.waitFor(() => !document.querySelector("wds-modal[heading]"));
const modal = () => page.evaluate(() => ({ heading: document.querySelector("wds-modal[heading]").getAttribute("heading"), body: document.querySelector("wds-modal[heading]").textContent.replace(/\s+/g, " ").trim() }));
const stored = () => page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  const list = await s.list();
  const full = list[0] ? await s.get(list[0].id) : null;
  s.close();
  return list.length ? { name: list[0].name, headSeq: list[0].headSeq, backedUpSeq: list[0].backedUpSeq, bytes: Array.from(full.bytes), count: list.length } : { count: 0 };
});
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const fileOf = (name, bytes) => { const p = path.join(workDir, name); fs.writeFileSync(p, Buffer.from(bytes)); return p; };
// The store is written after the dialog closes: wait until it holds exactly these bytes.
const settles = async (bytes) => {
  for (let i = 0; i < 100; i++) {
    if (same((await stored()).bytes ?? [], bytes)) return true;
    await new Promise((r) => setTimeout(r, 50));
  }
  return false;
};
const rowCells = () => page.evaluate(() => [...document.querySelectorAll("#vault-rows tr")].map((tr) => [...tr.children].slice(0, 7).map((td) => td.textContent.trim())));
const addPassword = async (name) => {
  await page.click("#add-item");
  await page.waitFor(() => document.getElementById("item-form-drawer").shadowRoot.querySelector("dialog").open);
  await page.type("#item-name", name);
  await page.type("#item-password", "secret-" + name);
  await page.click("#item-submit");
  await page.waitFor(() => !document.getElementById("item-form-drawer").shadowRoot.querySelector("dialog").open);
  await page.waitFor((n) => !!document.querySelector(`tr[data-item-name="${n}"]`), { args: [name] });
};
const prompt = () => page.evaluate(() => ({ shown: getComputedStyle(document.getElementById("backup-prompt")).display !== "none", reason: document.getElementById("backup-reason").textContent }));

await page.goto(baseURL + "/");
await ready();
const seed = await page.evaluate(async (pass) => {
  const { createClient } = await import("/api.js");
  const { openStore } = await import("/store.js");
  const { saveVault } = await import("/vaults.js");
  const c = await createClient();
  const keys = [await c.call("generateContactKey", { passphrase: pass }), await c.call("generateContactKey", { passphrase: pass })];
  const v = await c.call("createVault", { threshold: 2, passphrase: pass, contacts: keys.map((k, i) => ({ label: `C${i}`, publicKey: k.publicKey })), riskAcknowledged: true, riskTextVersion: 1 });
  const s = await openStore();
  const saved = await saveVault({ client: c, store: s, bytes: v.vault, name: "Personal" });
  await s.putKeyFile(saved.id, v.ownerKeyFile);
  s.close();
  c.close();
  return { vault: Array.from(v.vault), ownerKey: Array.from(v.ownerKeyFile) };
}, PASS);

const unlock = async () => {
  await go("vaults");
  await viewShown("vaults");
  await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 1);
  await page.click("#vault-rows tr button.wds-btn--secondary");
  await viewShown("unlock");
  await page.type("#unlock-passphrase", PASS);
  await page.click("#unlock-submit");
  await viewShown("vault");
};

// ---- the prompt follows every change ----
await unlock();
out.neverBackedUp = await prompt();
await page.click("#backup-dismiss");
await page.waitFor(() => document.getElementById("backup-prompt").hidden);
out.dismissed = await prompt();
await addPassword("one");
out.afterFirstChange = await prompt();
await page.click("#backup-download");
const mid = await browser.waitForDownload({ filename: "Personal.fsv" });
const midPath = fileOf("mid.fsv", mid.bytes);
await page.waitFor(() => document.getElementById("backup-prompt").hidden);
const afterMid = await stored();
out.midIsStored = same(Array.from(mid.bytes), afterMid.bytes);
out.midMarked = afterMid.backedUpSeq === afterMid.headSeq;
await addPassword("two");
out.afterSecondChange = await prompt();
await page.click("#backup-dismiss");
await page.waitFor(() => document.getElementById("backup-prompt").hidden);
out.dismissedAgain = await prompt();
await addPassword("three");
out.afterThirdChange = await prompt();
await page.click("#backup-download");
const newest = await browser.waitForDownload({ filename: "Personal.fsv" });
const newestPath = fileOf("newest.fsv", newest.bytes);
await page.waitFor(() => document.getElementById("backup-prompt").hidden);
const head3 = await stored();
out.newestIsStored = same(Array.from(newest.bytes), head3.bytes);
out.headsAdvance = [afterMid.headSeq, head3.headSeq];

// Locking forgets "later": the prompt is there again only if something is unsaved to a file. Nothing is.
await go("vaults");
await viewShown("vaults");
out.listBackedUp = await rowCells();

// ---- a change after a backup shows in the list, then export clears it ----
await page.click('#vault-rows tr button.wds-btn--secondary');
await viewShown("vault");
await addPassword("four");
await go("vaults");
await viewShown("vaults");
out.listPending = (await rowCells())[0][5];
await page.click("#vault-rows tr wds-menu-button button");
await page.click("#vault-rows tr .wds-menu-item:nth-of-type(1)"); // Export vault file
const exported = await browser.waitForDownload({ filename: "Personal.fsv" });
const head4 = await stored();
out.exportIsStored = same(Array.from(exported.bytes), head4.bytes);
await page.waitFor(() => document.querySelector("#vault-rows tr td:nth-child(6)")?.textContent.trim() === "Backed up");
out.listAfterExport = (await rowCells())[0][5];

// ---- import ----
await go("vault");
await viewShown("vault");
await page.click("#lock");
await viewShown("vaults");
const importFile = async (file) => {
  await page.setInputFiles("#import-file", [file]);
};
out.importEnabled = await page.evaluate(() => !document.getElementById("import-vault").disabled);

// The browser holds four changes; the copy with three is older: a rollback.
await importFile(newestPath);
await modalOpen();
out.rollback = await modal();
out.rollback.storeBefore = head4.headSeq;
await page.click("wds-modal[heading] .wds-btn--secondary"); // cancel
await modalGone();
out.afterCancel = { sameStore: same((await stored()).bytes, head4.bytes), headSeq: (await stored()).headSeq };

// Exactly the stored copy: nothing to do.
fs.writeFileSync(path.join(workDir, "current.fsv"), Buffer.from(exported.bytes));
await importFile(path.join(workDir, "current.fsv"));
await waitToast("Already in this browser");
out.sameCopy = { toast: (await toasts()).find((t) => t.includes("Already")), modalShown: await page.evaluate(() => !!document.querySelector("wds-modal[heading]")), unchanged: same((await stored()).bytes, head4.bytes) };

// A diverging copy: the same vault with different events after the common history, at least as long as what was seen.
const forkBytes = await page.evaluate(async (vault, ownerKey, pass) => {
  const { createClient } = await import("/api.js");
  const c = await createClient();
  const opened = await c.call("unlock", { vault: new Uint8Array(vault), keyFile: new Uint8Array(ownerKey), passphrase: pass });
  let put;
  for (let i = 1; i <= 5; i++) put = await c.call("putItem", { session: opened.session, name: `elsewhere${i}`, value: "x" });
  await c.call("lock", { session: opened.session });
  c.close();
  return Array.from(put.vault);
}, seed.vault, seed.ownerKey, PASS);
const forkPath = fileOf("fork.fsv", forkBytes);
await importFile(forkPath);
await modalOpen();
out.fork = await modal();
await page.click("wds-modal[heading] .wds-btn--secondary");
await modalGone();
out.afterForkCancel = same((await stored()).bytes, head4.bytes);

// Importing the older copy and confirming: the rollback is allowed on purpose and is tracked from now on.
await importFile(midPath);
await modalOpen();
out.rollbackOlder = await modal();
await page.click("wds-modal[heading] .wds-btn--danger");
await modalGone();
await waitToast("Vault replaced");
const afterRollback = await stored();
out.rolledBack = { isMid: same(afterRollback.bytes, Array.from(mid.bytes)), name: afterRollback.name, marked: afterRollback.backedUpSeq >= afterRollback.headSeq };

// The newer copy extends what is now tracked: a plain replace, asked first.
await importFile(newestPath);
await modalOpen();
out.newer = await modal();
await page.click("wds-modal[heading] .wds-btn--primary");
await modalGone();
out.afterNewer = { isNewest: await settles(Array.from(newest.bytes)) };

// An open vault is never replaced underneath the session.
await page.click("#vault-rows tr button.wds-btn--secondary");
await viewShown("unlock");
await page.type("#unlock-passphrase", PASS);
await page.click("#unlock-submit");
await viewShown("vault");
await go("vaults");
await viewShown("vaults");
await importFile(midPath);
await waitToast("This vault is open");
out.whileOpen = { modalShown: await page.evaluate(() => !!document.querySelector("wds-modal[heading]")), unchanged: same((await stored()).bytes, Array.from(newest.bytes)) };
await page.click("#vault-rows tr button.wds-btn--secondary");
await viewShown("vault");
await page.click("#lock");
await viewShown("vaults");

// A file that is not a vault is refused and changes nothing.
const junk = path.join(workDir, "junk.fsv");
fs.writeFileSync(junk, "this is not a vault");
await importFile(junk);
await waitToast("Could not import that file");
out.junk = { toast: (await toasts()).find((t) => t.includes("Could not import")), unchanged: same((await stored()).bytes, Array.from(newest.bytes)) };

// Deleted from the browser, a vault file brings it back under the file's name, with its history still checked.
await page.click("#vault-rows tr wds-menu-button button");
await page.click("#vault-rows tr .wds-menu-item:last-of-type");
await modalOpen();
await page.click("wds-modal[heading] .wds-btn--danger");
await modalGone();
await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 0);
await importFile(newestPath);
await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 1);
const restored = await stored();
out.restored = { name: restored.name, isNewest: same(restored.bytes, Array.from(newest.bytes)), marked: restored.backedUpSeq === restored.headSeq, hasKeyFile: await page.evaluate(() => document.querySelector("#vault-rows tr td:nth-child(7)").textContent.trim()) };
// ...and an older copy of it is still flagged even though nothing is stored.
await page.click("#vault-rows tr wds-menu-button button");
await page.click("#vault-rows tr .wds-menu-item:last-of-type");
await modalOpen();
await page.click("wds-modal[heading] .wds-btn--danger");
await modalGone();
await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 0);
await importFile(midPath);
await modalOpen();
out.rollbackAfterDelete = await modal();
await page.click("wds-modal[heading] .wds-btn--secondary");
await modalGone();
out.nothingStored = (await stored()).count;

out.hiddenButVisible = await page.evaluate(() => [...document.querySelectorAll("[hidden]")].filter((e) => getComputedStyle(e).display !== "none").map((e) => e.id || e.tagName));

// ---- verdict ----
await new Promise((r) => setTimeout(r, 300));
out.violations = await page.violations();
out.exceptions = page.exceptions.map((e) => `${e.target} ${e.text.split("\n")[0]}`);
out.consoleErrors = page.console.filter((c) => ["error", "warning"].includes(c.type)).map((c) => c.text);
out.requests = page.requests.map((r) => ({ method: r.method, url: new URL(r.url).pathname + new URL(r.url).search, status: r.status, failed: r.failed, hasBody: r.postData !== null }));
await browser.close();
process.stdout.write("RESULT:" + JSON.stringify(out) + "\n", () => process.exit(0));
