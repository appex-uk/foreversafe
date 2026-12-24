// Rename and remove item UI flows, persistence and confirmation.
import { findBrowser, launch } from "./cdp.mjs";

const [, , baseURL] = process.argv;
if (!findBrowser()) {
  console.log("SKIP:no Edge, Chrome or Chromium found (set FOREVERSAFE_BROWSER to use another)");
  process.exit(0);
}

const browser = await launch();
const page = await browser.newPage();
const out = {};
const PASS = "correct horse battery staple";
const ready = () => page.waitFor(() => document.documentElement.dataset.cryptoState === "ready", { timeout: 60000 });
const viewShown = (name) => page.waitFor((n) => getComputedStyle(document.querySelector(`[data-view="${n}"]`)).display !== "none", { args: [name] });
const drawerOpen = (id) => page.waitFor((i) => document.getElementById(i).shadowRoot.querySelector("dialog").open, { args: [id] });
const drawerClosed = (id) => page.waitFor((i) => !document.getElementById(i).shadowRoot.querySelector("dialog").open, { args: [id] });
const modalOpen = () => page.waitFor(() => !!document.querySelector("wds-modal[heading]")?.shadowRoot?.querySelector("dialog")?.open);
const modalGone = () => page.waitFor(() => !document.querySelector("wds-modal[heading]"));
const rows = () => page.evaluate(() => [...document.querySelectorAll("#item-rows tr")].map((tr) => tr.dataset.itemName));

await page.goto(baseURL + "/");
await ready();
await page.evaluate(async (pass) => {
  const { createClient } = await import("/api.js");
  const { openStore } = await import("/store.js");
  const { saveVault } = await import("/vaults.js");
  const c = await createClient();
  const k1 = await c.call("generateContactKey", { passphrase: pass });
  const k2 = await c.call("generateContactKey", { passphrase: pass });
  const v = await c.call("createVault", { threshold: 2, passphrase: pass, contacts: [{ label: "C1", publicKey: k1.publicKey }, { label: "C2", publicKey: k2.publicKey }], riskAcknowledged: true, riskTextVersion: 1 });
  const put = await c.call("putItem", { session: v.session, name: "old", value: "keep-me" });
  const s = await openStore();
  const saved = await saveVault({ client: c, store: s, bytes: put.vault, name: "Mutation" });
  await s.putKeyFile(saved.id, v.ownerKeyFile);
  s.close(); c.close();
}, PASS);

await page.evaluate(() => { location.hash = "#/vaults"; });
await page.reload();
await viewShown("vaults");
await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 1);
await page.click("#vault-rows tr button.wds-btn--secondary");
await viewShown("unlock");
await page.type("#unlock-passphrase", PASS);
await page.click("#unlock-submit");
await viewShown("vault");

// Add the two real items so rename/remove are exercised against the UI.
for (const name of ["taken"]) {
  await page.click("#add-item");
  await drawerOpen("item-form-drawer");
  await page.type("#item-name", name);
  await page.type("#item-password", name === "old" ? "keep-me" : "other");
  await page.click("#item-submit");
  await drawerClosed("item-form-drawer");
  await page.waitFor((n) => !!document.querySelector(`tr[data-item-name="${n}"]`), { args: [name] });
}

// Rename to an occupied name is refused and changes nothing.
await page.click('tr[data-item-name="old"] wds-menu-button button');
await page.click('tr[data-item-name="old"] .wds-menu-item:nth-of-type(3)');
await drawerOpen("item-rename-drawer");
await page.evaluate(() => { document.getElementById("rename-new").value = ""; });
await page.type("#rename-new", "taken");
await page.click("#rename-submit");
await page.waitFor(() => !document.getElementById("rename-error").hidden);
out.renameOccupied = await page.evaluate(() => ({ error: document.getElementById("rename-error").textContent, open: document.getElementById("item-rename-drawer").shadowRoot.querySelector("dialog").open, rows: [...document.querySelectorAll("#item-rows tr")].map((tr) => tr.dataset.itemName) }));

// Empty name is refused. A successful rename keeps the item and changes one event.
await page.evaluate(() => { document.getElementById("rename-new").value = ""; });
await page.click("#rename-submit");
await page.waitFor(() => !document.querySelector("#field-rename-new .wds-error-text").hidden);
out.renameEmpty = await page.evaluate(() => document.querySelector("#field-rename-new .wds-error-text").textContent);
await page.evaluate(() => { document.getElementById("rename-new").value = ""; });
await page.type("#rename-new", "new-name");
await page.click("#rename-submit");
await drawerClosed("item-rename-drawer");
await page.waitFor(() => !!document.querySelector('tr[data-item-name="new-name"]'));
out.renamed = await rows();

// Remove asks; cancel changes nothing, confirm removes it and it stays gone on reload.
await page.click('tr[data-item-name="taken"] wds-menu-button button');
await page.click('tr[data-item-name="taken"] .wds-menu-item:nth-of-type(4)');
await modalOpen();
out.removeHeading = await page.evaluate(() => document.querySelector("wds-modal[heading]").getAttribute("heading"));
await page.click("wds-modal[heading] .wds-btn--secondary");
await modalGone();
out.afterCancel = await rows();
await page.click('tr[data-item-name="taken"] wds-menu-button button');
await page.click('tr[data-item-name="taken"] .wds-menu-item:nth-of-type(4)');
await modalOpen();
await page.click("wds-modal[heading] .wds-btn--danger");
await modalGone();
await page.waitFor(() => !document.querySelector('tr[data-item-name="taken"]'));
out.afterRemove = await rows();

await page.click("#lock");
await viewShown("vaults");
await page.reload();
await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 1);
await page.click("#vault-rows tr button.wds-btn--secondary");
await viewShown("unlock");
await page.type("#unlock-passphrase", PASS);
await page.click("#unlock-submit");
await viewShown("vault");
out.afterReload = await rows();
await page.click("#show-audit");
await drawerOpen("audit-modal");
out.auditAfterReload = await page.evaluate(() =>
  [...document.querySelectorAll("#audit-rows tr")].map((row) => row.textContent));
await page.click("#audit-modal [data-wds-close]");
await drawerClosed("audit-modal");

await page.click('tr[data-item-name="new-name"] td:first-child button');
await drawerOpen("item-view-drawer");
await page.click('#view-secret button[aria-label="Show secret"]');
out.valueKept = await page.waitFor(() => document.getElementById("view-secret").textContent.trim());

out.hiddenButVisible = await page.evaluate(() => [...document.querySelectorAll("[hidden]")].filter((e) => getComputedStyle(e).display !== "none").map((e) => e.id || e.tagName));
await new Promise((r) => setTimeout(r, 300));
out.violations = await page.violations();
out.exceptions = page.exceptions.map((e) => `${e.target} ${e.text.split("\n")[0]}`);
out.consoleErrors = page.console.filter((c) => ["error", "warning"].includes(c.type)).map((c) => c.text);
await browser.close();
process.stdout.write("RESULT:" + JSON.stringify(out) + "\n", () => process.exit(0));
