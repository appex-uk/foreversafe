// The contact page and adding a recovery contact through the real UI.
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
const CONTACT_PASS = "a different long passphrase";
const ready = () => page.waitFor(() => document.documentElement.dataset.cryptoState === "ready", { timeout: 60000 });
const viewShown = (name) => page.waitFor((n) => getComputedStyle(document.querySelector(`[data-view="${n}"]`)).display !== "none", { args: [name] });
const drawerOpen = (id) => page.waitFor((i) => document.getElementById(i).shadowRoot.querySelector("dialog").open, { args: [id] });
const drawerClosed = (id) => page.waitFor((i) => !document.getElementById(i).shadowRoot.querySelector("dialog").open, { args: [id] });
const visible = (id) => page.evaluate((i) => getComputedStyle(document.getElementById(i)).display !== "none", id);
const errors = (scope) => page.evaluate((s) => [...document.querySelectorAll(`${s} .wds-error-text`)].filter((e) => !e.hidden && e.textContent).map((e) => e.textContent), scope);
const stored = () => page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  const [rec] = await s.list();
  const full = await s.get(rec.id);
  const head = await s.getHead(rec.id);
  s.close();
  return { id: rec.id, headSeq: rec.headSeq, head: head.head, bytes: Array.from(full.bytes) };
});
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// ---- a stored vault with two contacts ----
await page.goto(baseURL + "/");
await ready();
out.navigation = await page.evaluate(() => [...document.querySelectorAll(".wds-sidenav > div")].map((group) => ({
  label: group.querySelector(".wds-sidenav-group-label")?.textContent.trim(),
  links: [...group.querySelectorAll("[data-nav]")].map((a) => a.textContent.trim()),
})));
const original = await page.evaluate(async (pass) => {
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
  return { existingKey: keys[0].publicKey };
}, PASS);

// ---- the contact page ----
await page.evaluate(() => { location.hash = "#/contact"; });
await viewShown("contact");
await page.type("#contact-passphrase", "short");
await page.type("#contact-confirm", "different");
await page.click("#contact-submit");
await page.waitFor(() => !document.querySelector("#field-contact-passphrase .wds-error-text").hidden);
out.contactValidation = await errors("#contact-form");
await page.evaluate(() => { for (const id of ["contact-passphrase", "contact-confirm"]) document.getElementById(id).value = ""; });
await page.type("#contact-passphrase", CONTACT_PASS);
await page.type("#contact-confirm", CONTACT_PASS);
await page.click("#contact-submit");
await page.waitFor(() => !document.getElementById("contact-result").hidden);
const made = await page.evaluate(() => ({
  publicKey: document.getElementById("contact-public").value,
  fingerprint: document.getElementById("contact-fingerprint").textContent,
  passphraseCleared: document.getElementById("contact-passphrase").value === "" && document.getElementById("contact-confirm").value === "",
  formHidden: getComputedStyle(document.getElementById("contact-form")).display === "none",
}));
out.contactResult = { ...made, publicKey: undefined, publicKeyLength: made.publicKey.length };
await page.click("#contact-download");
const keyDownload = await browser.waitForDownload({ filename: "recovery-contact.key" });
out.contactKeyDownload = keyDownload.bytes.length > 100;
out.contactKeyHoldsNoPublicKey = !Buffer.from(keyDownload.bytes).toString("latin1").includes(made.publicKey);

// Leaving the page discards the key; coming back shows a fresh form.
await page.evaluate(() => { location.hash = "#/status"; });
await viewShown("status");
await page.evaluate(() => { location.hash = "#/contact"; });
await viewShown("contact");
out.contactDiscarded = await page.evaluate(() => ({
  formShown: getComputedStyle(document.getElementById("contact-form")).display !== "none",
  resultHidden: getComputedStyle(document.getElementById("contact-result")).display === "none",
  publicEmpty: document.getElementById("contact-public").value === "",
  fingerprintEmpty: document.getElementById("contact-fingerprint").textContent === "",
}));

// ---- unlock the vault through the UI ----
await page.evaluate(() => { location.hash = "#/vaults"; });
await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 1);
await page.click("#vault-rows tr button.wds-btn--secondary");
await viewShown("unlock");
await page.type("#unlock-passphrase", PASS);
await page.click("#unlock-submit");
await viewShown("vault");
out.before = await page.evaluate(() => ({
  policy: document.getElementById("vault-policy").textContent,
  rows: document.querySelectorAll("#vault-contacts tr").length,
  noticeHidden: getComputedStyle(document.getElementById("contact-added")).display === "none",
}));
const head0 = await stored();

// ---- add the contact ----
await page.click("#add-contact");
await drawerOpen("contact-drawer");
await page.type("#add-label", "Draft");
await page.click("#add-key-help");
await page.waitFor(() => document.getElementById("key-help").shadowRoot.querySelector("dialog").open);
await page.click("#key-help-close");
out.addDraftPreserved = await page.evaluate(() => document.getElementById("add-label").value === "Draft");
await page.click("#add-key-help");
await page.click("#key-help-contact");
await viewShown("contact");
await drawerClosed("contact-drawer");
await page.evaluate(() => { location.hash = "#/vault"; });
await viewShown("vault");
await page.click("#add-contact");
await drawerOpen("contact-drawer");
out.form = await page.evaluate(() => ({
  options: [...document.querySelectorAll("#add-threshold option")].map((o) => [o.value, o.textContent, o.selected]),
  hint: document.getElementById("add-threshold-hint").textContent,
  explains: document.getElementById("contact-drawer").textContent.includes("does not revoke") || document.getElementById("contact-drawer").textContent.replace(/\s+/g, " ").includes("not revoke anyone"),
}));
await page.click("#add-submit"); // nothing filled in
await page.waitFor(() => !document.querySelector("#field-add-label .wds-error-text").hidden);
out.emptyErrors = await errors("#contact-add-form");

await page.type("#add-label", "Dana");
await page.type("#add-key", "not a key");
await page.waitFor(() => !document.querySelector("#field-add-key .wds-error-text").hidden);
out.badKey = await errors("#field-add-key");
await page.evaluate(() => { document.getElementById("add-key").value = ""; });
await page.type("#add-key", original.existingKey);
await page.waitFor(() => !document.querySelector("#field-add-key .wds-error-text").hidden);
out.duplicateKey = await errors("#field-add-key");
await page.evaluate(() => { document.getElementById("add-key").value = ""; });
await page.type("#add-key", made.publicKey);
await page.waitFor(() => document.getElementById("add-fingerprint").textContent.startsWith("Fingerprint:"));
out.shownFingerprint = await page.evaluate(() => document.getElementById("add-fingerprint").textContent.replace("Fingerprint: ", ""));
await page.click("#add-submit"); // fingerprint not confirmed yet
await page.waitFor(() => !document.querySelector("#field-add-confirmed .wds-error-text").hidden);
out.unconfirmed = await errors("#field-add-confirmed");
out.headUnchangedByRefusals = (await stored()).headSeq === head0.headSeq;
await page.select("#add-threshold", "3");
await page.click("#add-confirmed");
await page.click("#add-submit");
await drawerClosed("contact-drawer");
await page.waitFor(() => document.querySelectorAll("#vault-contacts tr").length === 3);
out.after = await page.evaluate(() => ({
  policy: document.getElementById("vault-policy").textContent,
  shareSet: document.getElementById("vault-shareset").textContent,
  rows: [...document.querySelectorAll("#vault-contacts tr")].map((tr) => [...tr.children].map((td) => td.textContent)),
  noticeShown: getComputedStyle(document.getElementById("contact-added")).display !== "none",
  summary: document.getElementById("added-summary").textContent,
  notice: document.getElementById("contact-added").textContent.replace(/\s+/g, " "),
  unsavedHidden: document.getElementById("unsaved").hidden,
}));
const head1 = await stored();
out.heads = { h0: head0.headSeq, h1: head1.headSeq, differ: head0.head !== head1.head };

// The download is the stored vault, byte for byte.
await page.click("#added-download");
const vaultDownload = await browser.waitForDownload({ filename: "Personal.fsv" });
out.downloadIsStored = same(Array.from(vaultDownload.bytes), head1.bytes);

// ---- it persists ----
await page.evaluate(() => { location.hash = "#/vaults"; });
await page.reload();
await viewShown("vaults");
await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 1);
await page.click("#vault-rows tr button.wds-btn--secondary");
await viewShown("unlock");
await page.type("#unlock-passphrase", PASS);
await page.click("#unlock-submit");
await viewShown("vault");
out.afterReload = await page.evaluate(() => ({
  policy: document.getElementById("vault-policy").textContent,
  names: [...document.querySelectorAll("#vault-contacts tr")].map((tr) => tr.children[1].textContent),
  noticeHidden: getComputedStyle(document.getElementById("contact-added")).display === "none",
}));

// ---- the generated key file works with the updated vault ----
out.keyOpensNewVault = await page.evaluate(async (vaultBytes, keyBytes, pass) => {
  const { createClient } = await import("/api.js");
  const c = await createClient();
  try {
    const vault = new Uint8Array(vaultBytes);
    const request = await c.call("recoveryRequest", { vault, passphrase: pass });
    const offer = await c.call("openShare", { vault, keyFile: new Uint8Array(keyBytes), passphrase: pass, request: request.request });
    const d = offer.details;
    await c.call("closeShare", { offer: offer.offer });
    return { index: d.index, threshold: d.policy.threshold, total: d.policy.total, shareSet: d.policy.shareSet };
  } finally { c.close(); }
}, Array.from(vaultDownload.bytes), Array.from(keyDownload.bytes), CONTACT_PASS);

out.hiddenButVisible = await page.evaluate(() => [...document.querySelectorAll("[hidden]")].filter((e) => getComputedStyle(e).display !== "none").map((e) => e.id || e.tagName));

// ---- verdict ----
await new Promise((r) => setTimeout(r, 300));
out.violations = await page.violations();
out.exceptions = page.exceptions.map((e) => `${e.target} ${e.text.split("\n")[0]}`);
out.consoleErrors = page.console.filter((c) => ["error", "warning"].includes(c.type)).map((c) => c.text);
out.requests = page.requests.map((r) => ({ method: r.method, url: new URL(r.url).pathname + new URL(r.url).search, status: r.status, failed: r.failed, hasBody: r.postData !== null }));
await browser.close();
process.stdout.write("RESULT:" + JSON.stringify(out) + "\n", () => process.exit(0));
