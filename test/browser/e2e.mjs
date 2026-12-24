// The headline scenario, entirely through the UI: five people generate keys, the owner creates a vault
// for 3-of-5 recovery, stores a secret, adds the fifth contact, backs the vault up, then loses the
// owner key and the browser's copy, and three contacts help recover it from the backup file alone.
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
const OWNER_PASS = "e2e owner passphrase: quartz lantern";
const CONTACT_PASS = (n) => `e2e contact ${n} passphrase: river stone`;
const ONETIME_PASS = "e2e one-time recovery passphrase";
const NEW_PASS = "e2e new owner passphrase: amber falcon";
const SECRET = "e2e-secret-ghp_7f3a9c51d2b84e60";
const SECRETS = { OWNER_PASS, ONETIME_PASS, NEW_PASS, SECRET, ...Object.fromEntries([1, 2, 3, 4, 5].map((n) => [`CONTACT_${n}`, CONTACT_PASS(n)])) };
out.secretValues = Object.values(SECRETS);

const go = (name) => page.evaluate((n) => { location.hash = `#/${n}`; }, name);
const viewShown = (name) => page.waitFor((n) => getComputedStyle(document.querySelector(`[data-view="${n}"]`)).display !== "none", { args: [name] });
const ready = () => page.waitFor(() => document.documentElement.dataset.cryptoState === "ready", { timeout: 60000 });
const shown = (id) => page.evaluate((i) => getComputedStyle(document.getElementById(i)).display !== "none", id);
const text = (id) => page.evaluate((i) => document.getElementById(i).textContent.replace(/\s+/g, " ").trim(), id);
const fileOf = (name, bytes) => { const p = path.join(workDir, name); fs.writeFileSync(p, Buffer.from(bytes)); return p; };
const modalOpen = () => page.waitFor(() => !!document.querySelector("wds-modal[heading]")?.shadowRoot?.querySelector("dialog")?.open);
const modalGone = () => page.waitFor(() => !document.querySelector("wds-modal[heading]"));
const drawerOpen = (id) => page.waitFor((i) => document.getElementById(i).shadowRoot.querySelector("dialog").open, { args: [id] });
const drawerClosed = (id) => page.waitFor((i) => !document.getElementById(i).shadowRoot.querySelector("dialog").open, { args: [id] });

await page.goto(baseURL + "/");
await ready();

// ---- 1. five contacts each generate a key on their own page ----
const contacts = [];
await go("contact");
await viewShown("contact");
for (let n = 1; n <= 5; n++) {
  await page.type("#contact-passphrase", CONTACT_PASS(n));
  await page.type("#contact-confirm", CONTACT_PASS(n));
  await page.click("#contact-submit");
  await page.waitFor(() => !document.getElementById("contact-result").hidden);
  const publicKey = await page.evaluate(() => document.getElementById("contact-public").value);
  const fingerprint = await text("contact-fingerprint");
  await page.click("#contact-download");
  const dl = await browser.waitForDownload({ filename: "recovery-contact.key" });
  contacts.push({ n, publicKey, fingerprint, keyPath: fileOf(`contact${n}.key`, dl.bytes) });
  await page.click("#contact-another");
}

// ---- 2. the owner creates a vault with four of them (threshold 3) ----
await go("create");
await viewShown("create");
await page.click("#create-use-recovery");
await page.type("#create-name", "Family vault");
for (let i = 0; i < 1; i++) await page.click("#add-contact-row"); // the form starts with three rows
for (let i = 1; i <= 4; i++) {
  await page.type(`#contact-label-${i}`, `Contact ${i}`);
  await page.type(`#contact-key-${i}`, contacts[i - 1].publicKey);
}
await page.waitFor(() => [...document.querySelectorAll("#contact-rows .wds-text-sm")].every((p) => p.textContent.startsWith("Fingerprint:")));
await page.select("#create-threshold", "3");
await page.type("#create-passphrase", OWNER_PASS);
await page.type("#create-confirm", OWNER_PASS);
await page.click("#create-risk-saved");
await page.click("#create-risk-admin");
await page.click("#create-risk-org");
await page.click("#create-submit");
await page.waitFor(() => !document.getElementById("create-result").hidden, { timeout: 30000 });
out.created = { policy: await text("result-policy") };
await page.click("#download-key");
const ownerKey = await browser.waitForDownload({ filename: "Family_vault.owner.key" });
await page.click("#continue");
await viewShown("vault");

// ---- 3. a secret, a document-free note ----
await page.click("#add-item");
await drawerOpen("item-form-drawer");
await page.type("#item-name", "bank");
await page.type("#item-password", SECRET);
await page.click("#item-submit");
await drawerClosed("item-form-drawer");
await page.waitFor(() => !!document.querySelector('tr[data-item-name="bank"]'));

// ---- 4. the fifth contact is added ----
await page.click("#add-contact");
await drawerOpen("contact-drawer");
await page.type("#add-label", "Contact 5");
await page.type("#add-key", contacts[4].publicKey);
await page.waitFor(() => document.getElementById("add-fingerprint").textContent.startsWith("Fingerprint:"));
out.fifthFingerprintMatches = (await text("add-fingerprint")).replace("Fingerprint: ", "") === contacts[4].fingerprint;
await page.click("#add-confirmed");
await page.click("#add-submit");
await drawerClosed("contact-drawer");
await page.waitFor(() => document.querySelectorAll("#vault-contacts tr").length === 5);
out.policyAfterAdd = await text("vault-policy");

// ---- 5. back up ----
await page.waitFor(() => !document.getElementById("backup-prompt").hidden);
await page.click("#backup-download");
const backup = await browser.waitForDownload({ filename: "Family_vault.fsv" });
const backupPath = fileOf("backup.fsv", backup.bytes);
await page.waitFor(() => document.getElementById("backup-prompt").hidden);

// ---- 6. the owner key and the browser's copy are lost ----
await page.click("#lock");
await viewShown("vaults");
await page.click("#vault-rows tr wds-menu-button button");
await page.click("#vault-rows tr .wds-menu-item:last-of-type");
await modalOpen();
await page.click("wds-modal[heading] .wds-btn--danger");
await modalGone();
await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 0);

// ---- 7. recovery: a request, then three contacts help (one of them the contact added later) ----
await go("recover");
await viewShown("recover");
await page.setInputFiles("#req-vault", [backupPath]);
await page.type("#req-passphrase", ONETIME_PASS);
await page.click("#request-submit");
await page.waitFor(() => !document.getElementById("request-result").hidden);
const fingerprint = (await text("request-fingerprint")).replace(/ /g, "");
await page.click("#request-download");
const requestPath = fileOf("recovery.request", (await browser.waitForDownload({ filename: "recovery.request" })).bytes);
await page.click("#request-key-download");
const onetimePath = fileOf("onetime.key", (await browser.waitForDownload({ filename: "recovery-onetime.key" })).bytes);

const sharePaths = [];
for (const n of [1, 3, 5]) {
  await go("help");
  await viewShown("help");
  if (await shown("help-released")) await page.click("#help-another");
  await page.setInputFiles("#help-vault", [backupPath]);
  await page.setInputFiles("#help-request", [requestPath]);
  await page.setInputFiles("#help-key", [contacts[n - 1].keyPath]);
  await page.type("#help-passphrase", CONTACT_PASS(n));
  await page.click("#help-submit");
  await page.waitFor(() => !document.getElementById("help-offer").hidden);
  out[`slot${n}`] = await text("offer-slot");
  await page.type("#offer-typed", fingerprint);
  await page.click("#offer-release");
  await page.waitFor(() => !document.getElementById("help-released").hidden);
  await page.click("#share-download");
  sharePaths.push(fileOf(`share${n}.share`, (await browser.waitForDownload({ filename: "recovery.share" })).bytes));
}

await go("recover");
await viewShown("recover");
await page.setInputFiles("#rec-vault", [backupPath]);
await page.setInputFiles("#rec-request", [requestPath]);
await page.setInputFiles("#rec-key", [onetimePath]);
await page.type("#rec-keypass", ONETIME_PASS);
await page.setInputFiles("#rec-shares", sharePaths);
await page.evaluate(() => { document.getElementById("rec-name").value = ""; });
await page.type("#rec-name", "Recovered family vault");
await page.type("#rec-pass", NEW_PASS);
await page.type("#rec-confirm", NEW_PASS);
await page.click("#recover-submit");
await page.waitFor(() => !document.getElementById("recover-result").hidden, { timeout: 30000 });
await page.click("#recover-key-download");
await browser.waitForDownload({ filename: "Recovered_family_vault.owner.key" });
await page.waitFor(() => !document.getElementById("recover-continue").disabled);
await page.click("#recover-continue");
await viewShown("vault");

// ---- 8. the secret is back ----
// Toasts sit over the bottom-left for a few seconds; let them go rather than click through them.
await page.waitFor(() => ![...document.querySelectorAll("wds-toast-container")].some((c) => c.shadowRoot.querySelector(".toast")), { timeout: 20000 });
await page.click('tr[data-item-name="bank"] td:first-child button');
await drawerOpen("item-view-drawer");
out.recovered = await page.evaluate(() => ({
  name: document.getElementById("vault-name").textContent,
  policy: document.getElementById("vault-policy").textContent,
  contacts: document.querySelectorAll("#vault-contacts tr").length,
  secret: document.getElementById("view-secret").value,
}));
await page.click("#item-view-drawer [data-wds-close].wds-btn--primary");
await drawerClosed("item-view-drawer");

// ---- 9. nothing readable was ever stored by the browser ----
out.storedPlaintext = await page.evaluate(async (needles) => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  const found = [];
  const latin1 = (bytes) => { let t = ""; for (const b of bytes) t += String.fromCharCode(b); return t; };
  for (const v of await s.list()) {
    const full = await s.get(v.id);
    const blobs = { vault: full.bytes, keyFile: await s.getKeyFile(v.id) };
    for (const [what, bytes] of Object.entries(blobs)) {
      if (!bytes) continue;
      const hay = latin1(bytes);
      for (const n of needles) if (hay.includes(n)) found.push(`${what} contains ${n.slice(0, 8)}…`);
    }
  }
  s.close();
  return found;
}, out.secretValues);
out.pageText = await page.evaluate((needles) => needles.filter((n) => document.documentElement.outerHTML.includes(n) || document.documentElement.innerText.includes(n)), out.secretValues);

// ---- verdict ----
await new Promise((r) => setTimeout(r, 300));
out.violations = await page.violations();
out.exceptions = page.exceptions.map((e) => `${e.target} ${e.text.split("\n")[0]}`);
out.consoleErrors = page.console.filter((c) => ["error", "warning"].includes(c.type)).map((c) => c.text);
out.requests = page.requests.map((r) => ({ method: r.method, url: r.url, status: r.status, failed: r.failed, hasBody: r.postData !== null }));
delete out.secretValues;
await browser.close();
process.stdout.write("RESULT:" + JSON.stringify(out) + "\n", () => process.exit(0));
