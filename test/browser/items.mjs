// Storing, viewing, replacing and downloading items through the real UI.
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
const SECRET1 = "ghp_FirstSecretValue_1234567890";
const SECRET2 = "ghp_SecondSecretValue_0987654321";
const NOTE = "line one\nline two with ✓ and “quotes”\n\nline four";
const ready = () => page.waitFor(() => document.documentElement.dataset.cryptoState === "ready", { timeout: 60000 });
const viewShown = (name) => page.waitFor((n) => getComputedStyle(document.querySelector(`[data-view="${n}"]`)).display !== "none", { args: [name] });
const drawerOpen = (id) => page.waitFor((i) => document.getElementById(i).shadowRoot.querySelector("dialog").open, { args: [id] });
const drawerClosed = (id) => page.waitFor((i) => !document.getElementById(i).shadowRoot.querySelector("dialog").open, { args: [id] });
const rows = () => page.evaluate(() => [...document.querySelectorAll("#item-rows tr")].map((tr) => [tr.dataset.itemName, tr.children[1].textContent]));
const leaks = (needles) => page.evaluate((ns) => {
  const html = document.documentElement.outerHTML;
  const values = [...document.querySelectorAll("input,textarea")].map((e) => e.value).join("\n");
  const visible = document.documentElement.innerText;
  return ns.filter((n) => html.includes(n) || values.includes(n) || visible.includes(n));
}, needles);
const stored = () => page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  const [rec] = await s.list();
  const head = await s.getHead(rec.id);
  s.close();
  return { id: rec.id, headSeq: rec.headSeq, head: head.head, size: rec.size };
});

// Binary document with every byte value, bigger than one encryption bucket.
const doc = Buffer.alloc(5300);
for (let i = 0; i < doc.length; i++) doc[i] = (i * 7 + (i >> 8)) & 255;
for (let i = 0; i < 256; i++) doc[i] = i;
const docPath = path.join(workDir, "contract.bin");
fs.writeFileSync(docPath, doc);
const sameBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// ---- a stored vault, opened through the UI ----
await page.goto(baseURL + "/");
await ready();
await page.evaluate(async (pass) => {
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
}, PASS);

const unlockThroughUI = async () => {
  await page.reload();
  // Open is pressed as soon as the list appears, possibly before the cryptography module has started:
  // the press must not be lost.
  await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 1);
  await page.click("#vault-rows tr button.wds-btn--secondary");
  await viewShown("unlock");
  await page.type("#unlock-passphrase", PASS);
  await page.click("#unlock-submit");
  await viewShown("vault");
};
await unlockThroughUI();
out.empty = await page.evaluate(() => ({
  emptyShown: getComputedStyle(document.getElementById("items-empty")).display !== "none",
  tableHidden: getComputedStyle(document.getElementById("items-table")).display === "none",
}));
await page.click("#show-audit");
await drawerOpen("audit-modal");
out.auditInitial = await page.evaluate(() => ({
  rows: [...document.querySelectorAll("#audit-rows tr")].map((row) => row.textContent),
  times: [...document.querySelectorAll("#audit-rows tr")].map((row) => row.cells[1].textContent),
  note: document.getElementById("audit-limitations").textContent,
}));
await page.click("#audit-modal [data-wds-close]");
await drawerClosed("audit-modal");
out.auditClearedOnClose = await page.waitFor(() => document.getElementById("audit-rows").children.length === 0);
await page.evaluate(async () => {
  const { currentSession } = await import("/session.js");
  currentSession().scoped = true;
  dispatchEvent(new HashChangeEvent("hashchange"));
});
await page.waitFor(() => document.getElementById("show-audit").hidden);
out.scopedAuditBlocked = await page.evaluate(() => {
  document.getElementById("show-audit").click();
  return !document.getElementById("audit-modal").shadowRoot.querySelector("dialog").open &&
    document.getElementById("recovery-circle").hidden;
});
await page.evaluate(async () => {
  const { currentSession } = await import("/session.js");
  delete currentSession().scoped;
  dispatchEvent(new HashChangeEvent("hashchange"));
});
await page.waitFor(() => !document.getElementById("show-audit").hidden);
const head0 = await stored();

// ---- add a password ----
const addItem = async (fill) => {
  await page.click("#add-item");
  await drawerOpen("item-form-drawer");
  await fill();
  await page.click("#item-submit");
};
await page.click("#add-item");
await drawerOpen("item-form-drawer");
out.addForm = await page.evaluate(() => ({
  heading: document.getElementById("item-form-drawer").getAttribute("heading"),
  passwordShown: getComputedStyle(document.getElementById("field-item-password")).display !== "none",
  noteShown: getComputedStyle(document.getElementById("field-item-note")).display !== "none",
  fileShown: getComputedStyle(document.getElementById("field-item-file")).display !== "none",
  passwordType: document.getElementById("item-password").type,
}));
await page.click("#item-submit"); // nothing filled in
await page.waitFor(() => !document.querySelector("#field-item-name .wds-error-text").hidden);
out.addValidation = await page.evaluate(() => [...document.querySelectorAll("#item-form .wds-error-text")].filter((e) => !e.hidden).map((e) => e.textContent));
await page.type("#item-name", "github");
await page.type("#item-password", SECRET1);
await page.click("#item-show");
out.showWhileTyping = await page.evaluate(() => document.getElementById("item-password").type);
await page.click("#item-submit");
await drawerClosed("item-form-drawer");
await page.waitFor(() => document.querySelectorAll("#item-rows tr").length === 1);
out.afterAdd = { rows: await rows(), leaks: await leaks([SECRET1]), formCleared: await page.evaluate(() => document.getElementById("item-password").value) };
await page.click("#show-audit");
await drawerOpen("audit-modal");
out.auditAfterAdd = await page.evaluate(() => ({
  rows: [...document.querySelectorAll("#audit-rows tr")].map((row) => row.textContent),
  text: document.getElementById("audit-modal").textContent,
}));
await page.click("#audit-modal [data-wds-close]");
await drawerClosed("audit-modal");
const head1 = await stored();

// ---- add a note and a document ----
await addItem(async () => {
  await page.type("#item-name", "wifi");
  await page.select("#item-kind", "note");
  await page.type("#item-note", NOTE);
});
await drawerClosed("item-form-drawer");
await page.waitFor(() => document.querySelectorAll("#item-rows tr").length === 2);
await addItem(async () => {
  await page.select("#item-kind", "document");
  await page.setInputFiles("#item-file", [docPath]);
  await page.waitFor(() => document.getElementById("item-name").value === "contract.bin");
});
await drawerClosed("item-form-drawer");
await page.waitFor(() => document.querySelectorAll("#item-rows tr").length === 3);
out.afterAll = { rows: await rows(), leaks: await leaks([NOTE.split("\n")[0], SECRET1]) };
const head3 = await stored();

// ---- a duplicate name is refused and changes nothing ----
await addItem(async () => {
  await page.type("#item-name", "github");
  await page.type("#item-password", "not stored");
});
await page.waitFor(() => !document.getElementById("item-form-error").hidden);
out.duplicate = await page.evaluate(() => ({ error: document.getElementById("item-form-error").textContent, open: document.getElementById("item-form-drawer").shadowRoot.querySelector("dialog").open, rows: document.querySelectorAll("#item-rows tr").length }));
out.duplicateStoreSame = JSON.stringify(await stored()) === JSON.stringify(head3);
await page.click("#item-form-drawer [data-wds-close]");
await drawerClosed("item-form-drawer");

// ---- view the password: hidden until revealed ----
await page.click('tr[data-item-name="github"] td:first-child button');
await drawerOpen("item-view-drawer");
out.viewPassword = await page.evaluate(() => ({
  heading: document.getElementById("item-view-drawer").getAttribute("heading"),
  kind: document.getElementById("view-kind").textContent,
  secretShown: getComputedStyle(document.getElementById("view-password")).display !== "none",
  noteHidden: getComputedStyle(document.getElementById("view-note")).display === "none",
  hasValueAttribute: document.getElementById("view-secret").hasAttribute("value"),
  text: document.getElementById("view-secret").textContent.trim(),
  iconsRendered: [...document.querySelectorAll("#view-secret button")].every((b) => !!b.querySelector("wds-icon svg")),
}));
out.leaksWhileHidden = await leaks([SECRET1]);
await page.click('#view-secret button[aria-label="Show secret"]');
await page.waitFor((s) => document.getElementById("view-secret").textContent.includes(s), { args: [SECRET1] });
out.revealedShows = true;
await page.click('#view-secret button[aria-label="Hide secret"]');
await page.waitFor((s) => !document.getElementById("view-secret").textContent.includes(s), { args: [SECRET1] });
out.leaksAfterHide = await leaks([SECRET1]);
await page.evaluate(() => { window.__clip = null; navigator.clipboard.writeText = async (t) => { window.__clip = t; }; });
await page.click("#view-copy");
out.copied = await page.waitFor(() => window.__clip);
await page.click("#item-view-drawer [data-wds-close].wds-btn--primary");
await drawerClosed("item-view-drawer");
out.leaksAfterClose = await leaks([SECRET1]);
out.secretCleared = await page.waitFor(() => document.getElementById("view-secret").value === "", { timeout: 3000 }).catch(() => false);

// ---- view the note ----
await page.click('tr[data-item-name="wifi"] td:first-child button');
await drawerOpen("item-view-drawer");
out.noteHidden = { leaks: await leaks(["line one", "line four"]), textHidden: await page.evaluate(() => document.getElementById("view-note-text").hidden) };
await page.click("#view-note-toggle");
await page.waitFor(() => !document.getElementById("view-note-text").hidden);
out.noteShown = await page.evaluate(() => document.getElementById("view-note-text").textContent);
await page.click("#view-note-toggle");
await page.waitFor(() => document.getElementById("view-note-text").hidden);
out.noteHiddenAgain = await leaks(["line one"]);
await page.click("#item-view-drawer [data-wds-close].wds-btn--primary");
await drawerClosed("item-view-drawer");

// ---- view and download the document ----
await page.click('tr[data-item-name="contract.bin"] td:first-child button');
await drawerOpen("item-view-drawer");
out.docView = await page.evaluate(() => ({
  kind: document.getElementById("view-kind").textContent,
  type: document.getElementById("view-type").textContent,
  size: document.getElementById("view-size").textContent,
  downloadShown: getComputedStyle(document.getElementById("view-document")).display !== "none",
  passwordHidden: getComputedStyle(document.getElementById("view-password")).display === "none",
}));
await page.click("#view-download");
const dl = await browser.waitForDownload({ filename: "contract.bin" });
out.downloadExact = sameBytes(dl.bytes, doc);
await page.click("#item-view-drawer [data-wds-close].wds-btn--primary");
await drawerClosed("item-view-drawer");

// ---- replace the password ----
await page.click('tr[data-item-name="github"] wds-menu-button button');
await page.click('tr[data-item-name="github"] .wds-menu-item:nth-of-type(2)');
await drawerOpen("item-form-drawer");
out.replaceForm = await page.evaluate(() => ({
  heading: document.getElementById("item-form-drawer").getAttribute("heading"),
  nameReadonly: document.getElementById("item-name").readOnly,
  name: document.getElementById("item-name").value,
  note: getComputedStyle(document.getElementById("item-replace-note")).display !== "none",
  valueEmpty: document.getElementById("item-password").value === "",
}));
await page.type("#item-password", SECRET2);
await page.click("#item-submit");
await drawerClosed("item-form-drawer");
out.afterReplace = { rows: await rows(), leaks: await leaks([SECRET1, SECRET2]) };
const head4 = await stored();
out.heads = { h0: head0.headSeq, h1: head1.headSeq, h3: head3.headSeq, h4: head4.headSeq, hashesDiffer: new Set([head0.head, head1.head, head3.head, head4.head]).size === 4 };

// ---- everything survives lock, reload and unlock ----
await page.click("#show-audit");
await drawerOpen("audit-modal");
await page.evaluate(() => document.getElementById("lock").click());
await viewShown("vaults");
out.auditClearedOnLock = await page.waitFor(() =>
  !document.getElementById("audit-modal").shadowRoot.querySelector("dialog").open &&
  document.getElementById("audit-rows").children.length === 0);
await unlockThroughUI();
await page.waitFor(() => document.querySelectorAll("#item-rows tr").length === 3);
out.afterReload = { rows: await rows(), leaks: await leaks([SECRET1, SECRET2, "line one"]) };
await page.click('tr[data-item-name="github"] td:first-child button');
await drawerOpen("item-view-drawer");
await page.click('#view-secret button[aria-label="Show secret"]');
out.replacedValue = await page.waitFor(() => document.getElementById("view-secret").textContent.trim());
await page.click("#item-view-drawer [data-wds-close].wds-btn--primary");
await drawerClosed("item-view-drawer");
await page.click('tr[data-item-name="wifi"] td:first-child button');
await drawerOpen("item-view-drawer");
await page.click("#view-note-toggle");
out.noteAfterReload = await page.waitFor(() => document.getElementById("view-note-text").textContent);
await page.click("#item-view-drawer [data-wds-close].wds-btn--primary");
await drawerClosed("item-view-drawer");
await page.click('tr[data-item-name="contract.bin"] td:first-child button');
await drawerOpen("item-view-drawer");
await page.click("#view-download");
const dl2 = await browser.waitForDownload({ filename: "contract.bin" });
out.docAfterReload = sameBytes(dl2.bytes, doc);
await page.click("#item-view-drawer [data-wds-close].wds-btn--primary");
await drawerClosed("item-view-drawer");

// ---- another tab saved a different history first: the change is kept but reported, never silently lost ----
const forked = await page.evaluate(async (pass) => {
  const { createClient } = await import("/api.js");
  const { openStore } = await import("/store.js");
  const { saveVault } = await import("/vaults.js");
  const c2 = await createClient();
  const s = await openStore();
  const [rec] = await s.list();
  const full = await s.get(rec.id);
  const opened = await c2.call("unlock", { vault: full.bytes, keyFile: await s.getKeyFile(rec.id), passphrase: pass });
  const put = await c2.call("putItem", { session: opened.session, name: "from-another-tab", value: "x" });
  await saveVault({ client: c2, store: s, bytes: put.vault });
  const head = await s.getHead(rec.id);
  s.close();
  c2.close();
  return { seq: head.seq, head: head.head };
}, PASS);
await addItem(async () => {
  await page.type("#item-name", "late");
  await page.type("#item-password", "late secret");
});
await drawerClosed("item-form-drawer");
await page.waitFor(() => !document.getElementById("unsaved").hidden);
out.unsaved = await page.evaluate(() => ({
  reason: document.getElementById("unsaved-reason").textContent,
  rows: [...document.querySelectorAll("#item-rows tr")].map((tr) => tr.dataset.itemName),
}));
out.storeKeptTheOtherTab = (await stored()).head === forked.head;
await page.click("#unsaved-download");
const saved = await browser.waitForDownload({ filename: "Personal.fsv" });
out.unsavedDownload = JSON.parse(Buffer.from(saved.bytes).toString("utf8")).format;
await page.click("#unsaved-retry");
await new Promise((r) => setTimeout(r, 600));
out.stillUnsaved = await page.evaluate(() => !document.getElementById("unsaved").hidden);
// Locking asks first; cancelling keeps the vault open, confirming locks it.
await page.click("#lock");
await page.waitFor(() => !!document.querySelector("wds-modal[heading]")?.shadowRoot?.querySelector("dialog")?.open);
out.lockWarning = await page.evaluate(() => document.querySelector("wds-modal[heading]").getAttribute("heading"));
await page.click("wds-modal[heading] .wds-btn--secondary");
await page.waitFor(() => !document.querySelector("wds-modal[heading]"));
out.stillOpen = await page.evaluate(() => getComputedStyle(document.querySelector('[data-view="vault"]')).display !== "none");
await page.click("#lock");
await page.waitFor(() => !!document.querySelector("wds-modal[heading]")?.shadowRoot?.querySelector("dialog")?.open);
await page.click("wds-modal[heading] .wds-btn--danger");
await viewShown("vaults");
out.hiddenButVisible = await page.evaluate(() => [...document.querySelectorAll("[hidden]")].filter((e) => getComputedStyle(e).display !== "none").map((e) => e.id || e.tagName));

// ---- verdict ----
await new Promise((r) => setTimeout(r, 300));
out.violations = await page.violations();
out.exceptions = page.exceptions.map((e) => `${e.target} ${e.text.split("\n")[0]}`);
out.consoleErrors = page.console.filter((c) => ["error", "warning"].includes(c.type)).map((c) => c.text);
out.requests = page.requests.map((r) => ({ method: r.method, url: new URL(r.url).pathname + new URL(r.url).search, status: r.status, failed: r.failed, hasBody: r.postData !== null }));
await browser.close();
process.stdout.write("RESULT:" + JSON.stringify(out) + "\n", () => process.exit(0));
