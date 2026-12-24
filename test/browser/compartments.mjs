import fs from "node:fs";
import { findBrowser, launch } from "./cdp.mjs";

const [, , baseURL] = process.argv;
if (!findBrowser()) {
  console.log("SKIP:no Edge, Chrome or Chromium found");
  process.exit(0);
}
const browser = await launch();
const page = await browser.newPage();
const out = {};
const shown = (name) => page.waitFor((n) => getComputedStyle(document.querySelector(`[data-view="${n}"]`)).display !== "none", { args: [name] });
const drawer = (id, open) => page.waitFor((i, o) => document.getElementById(i).shadowRoot.querySelector("dialog").open === o, { args: [id, open] });
const rows = () => page.evaluate(() => [...document.querySelectorAll("#item-rows tr")].map((tr) => tr.dataset.itemName));

await page.goto(baseURL + "/");
await page.waitFor(() => document.documentElement.dataset.cryptoState === "ready", { timeout: 60000 });
const fixture = [...fs.readFileSync("../../internal/vault/testdata/golden.fsv")];
const key = [...fs.readFileSync("../../internal/vault/testdata/owner.key")];
await page.evaluate(async (vault, ownerKey) => {
  const { createClient } = await import("/api.js");
  const { openStore } = await import("/store.js");
  const { saveVault } = await import("/vaults.js");
  const client = await createClient();
  const store = await openStore();
  const saved = await saveVault({ client, store, bytes: new Uint8Array(vault), name: "Legacy" });
  await store.putKeyFile(saved.id, new Uint8Array(ownerKey));
  store.close(); client.close();
}, fixture, key);

const unlock = async () => {
  await page.reload();
  await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 1);
  await page.click("#vault-rows tr button.wds-btn--secondary");
  await shown("unlock");
  await page.type("#unlock-passphrase", "golden-passphrase");
  await page.click("#unlock-submit");
  await shown("vault");
};
const head = () => page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const store = await openStore();
  const [rec] = await store.list();
  store.close();
  return rec.headSeq;
});
await unlock();
out.migratedHead = await head();
out.initial = await page.evaluate(() => [...document.querySelector("#compartment-filter").options].map((o) => o.textContent));

const add = async (name, value) => {
  await page.click("#add-item");
  await drawer("item-form-drawer", true);
  await page.type("#item-name", name);
  await page.type("#item-password", value);
  await page.click("#item-submit");
  await drawer("item-form-drawer", false);
};
await add("shared", "personal-value");
await page.click("#compartment-create");
await drawer("compartment-drawer", true);
await page.type("#compartment-name", "work");
await page.click("#compartment-submit");
await drawer("compartment-drawer", false);
await add("shared", "work-value");
out.workRows = await rows();

await page.click('tr[data-item-name="shared"] wds-menu-button button');
await page.click('tr[data-item-name="shared"] .wds-menu-item:nth-of-type(5)');
await drawer("item-move-drawer", true);
await page.click("#item-move-submit");
await page.waitFor(() => !document.getElementById("item-move-error").hidden);
out.duplicateRejected = await page.evaluate(() => document.getElementById("item-move-error").textContent);
await page.click("#item-move-drawer [data-wds-close]");
await drawer("item-move-drawer", false);

await page.click('tr[data-item-name="shared"] wds-menu-button button');
await page.click('tr[data-item-name="shared"] .wds-menu-item:nth-of-type(3)');
await drawer("item-rename-drawer", true);
await page.evaluate(() => { document.getElementById("rename-new").value = ""; });
await page.type("#rename-new", "other");
await page.click("#rename-submit");
await drawer("item-rename-drawer", false);
await page.select("#compartment-filter", await page.evaluate(() => document.querySelector("#compartment-filter option").value));
await page.click('tr[data-item-name="shared"] wds-menu-button button');
await page.click('tr[data-item-name="shared"] .wds-menu-item:nth-of-type(5)');
await drawer("item-move-drawer", true);
await page.click("#item-move-submit");
await drawer("item-move-drawer", false);

await page.select("#compartment-filter", await page.evaluate(() => document.querySelector("#compartment-filter option:nth-child(2)").value));
out.movedRows = await rows();
await page.click("#compartment-rename");
await drawer("compartment-drawer", true);
await page.evaluate(() => { document.getElementById("compartment-name").value = ""; });
await page.type("#compartment-name", "office");
await page.click("#compartment-submit");
await drawer("compartment-drawer", false);
await page.click("#lock");
await shown("vaults");
await unlock();
out.headAfterReload = await head();
out.names = await page.evaluate(() => [...document.querySelector("#compartment-filter").options].map((o) => o.textContent));
await page.click("#show-audit");
await drawer("audit-modal", true);
out.auditAfterReload = await page.evaluate(() =>
  [...document.querySelectorAll("#audit-rows tr")].map((row) => row.textContent));
await page.click("#audit-modal [data-wds-close]");
await drawer("audit-modal", false);
await page.select("#compartment-filter", await page.evaluate(() => document.querySelector("#compartment-filter option:nth-child(2)").value));
out.reloadedRows = await rows();
await page.click('tr[data-item-name="shared"] td:first-child button');
await drawer("item-view-drawer", true);
await page.click('#view-secret button[aria-label="Show secret"]');
out.movedValue = await page.waitFor(() => document.getElementById("view-secret").textContent.trim());
await page.click("#item-view-drawer [data-wds-close].wds-btn--primary");
await drawer("item-view-drawer", false);
await page.click("#lock");
await shown("vaults");
await page.evaluate(async (vault) => {
  const { openStore } = await import("/store.js");
  const store = await openStore();
  const [rec] = await store.list();
  await store.commit({ id: rec.id, bytes: new Uint8Array(vault), headSeq: 1, head: "00".repeat(32) });
  store.close();
}, fixture);
await unlock();
await page.waitFor(() => !document.getElementById("unsaved").hidden);
out.failedMigration = await page.evaluate(async (vault) => {
  const { openStore } = await import("/store.js");
  const store = await openStore();
  const [meta] = await store.list();
  const rec = await store.get(meta.id);
  store.close();
  return {
    unsaved: !document.getElementById("unsaved").hidden,
    unchanged: rec.bytes.length === vault.length && rec.bytes.every((b, i) => b === vault[i]),
  };
}, fixture);
await page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const { createClient } = await import("/api.js");
  const store = await openStore();
  const [meta] = await store.list();
  const rec = await store.get(meta.id);
  const client = await createClient();
  const report = await client.call("verifyVault", { vault: rec.bytes });
  await store.commit({ id: meta.id, bytes: rec.bytes, headSeq: report.headSeq, head: report.head });
  client.close(); store.close();
});
await page.click("#unsaved-retry");
await page.waitFor(() => document.getElementById("unsaved").hidden);
out.retryHead = await head();
out.exceptions = page.exceptions.map((e) => e.text);
out.violations = await page.violations();
await browser.close();
process.stdout.write("RESULT:" + JSON.stringify(out) + "\n", () => process.exit(0));
