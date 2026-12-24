// A 3-of-5 recovery through the real UI, on a device that has never seen the vault and without the owner key.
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
const OWNER_PASS = "the original owner passphrase";
const CONTACT_PASS = "a contact passphrase 1234";
const ONETIME_PASS = "one time recovery passphrase";
const NEW_PASS = "brand new owner passphrase";
const SECRET = "ghp_RecoveredSecretValue_42";
const ready = () => page.waitFor(() => document.documentElement.dataset.cryptoState === "ready", { timeout: 60000 });
const go = (name) => page.evaluate((n) => { location.hash = `#/${n}`; }, name);
const viewShown = (name) => page.waitFor((n) => getComputedStyle(document.querySelector(`[data-view="${n}"]`)).display !== "none", { args: [name] });
const shown = (id) => page.evaluate((i) => getComputedStyle(document.getElementById(i)).display !== "none", id);
const text = (id) => page.evaluate((i) => document.getElementById(i).textContent, id);
const fileOf = (name, bytes) => { const p = path.join(workDir, name); fs.writeFileSync(p, Buffer.from(bytes)); return p; };
const storeState = () => page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  const list = await s.list();
  s.close();
  return list.map((v) => ({ name: v.name, id: v.id, hasKeyFile: v.hasKeyFile }));
});

// ---- a vault and five contacts, made out of band; nothing is stored in this browser ----
await page.goto(baseURL + "/");
await ready();
const setup = await page.evaluate(async (ownerPass, contactPass, secret) => {
  const { createClient } = await import("/api.js");
  const c = await createClient();
  const keys = [];
  for (let i = 0; i < 5; i++) keys.push(await c.call("generateContactKey", { passphrase: contactPass }));
  const v = await c.call("createVault", { threshold: 3, passphrase: ownerPass, contacts: keys.map((k, i) => ({ label: `C${i + 1}`, publicKey: k.publicKey })), riskAcknowledged: true, riskTextVersion: 1 });
  const put = await c.call("putItem", { session: v.session, name: "github", value: secret });
  await c.call("lock", { session: v.session });
  c.close();
  return { vault: Array.from(put.vault), ownerKey: Array.from(v.ownerKeyFile), contactKeys: keys.map((k) => Array.from(k.keyFile)) };
}, OWNER_PASS, CONTACT_PASS, SECRET);
const vaultPath = fileOf("original.fsv", setup.vault);
const contactPaths = setup.contactKeys.map((k, i) => fileOf(`contact${i + 1}.key`, k));
out.storeAtStart = await storeState();

// ---- step 1: the recoverer makes a request ----
await go("recover");
await viewShown("recover");
await page.click("#request-submit"); // nothing chosen
await page.waitFor(() => !document.querySelector("#field-req-vault .wds-error-text").hidden);
out.requestValidation = await page.evaluate(() => [...document.querySelectorAll("#request-form .wds-error-text")].filter((e) => !e.hidden && e.textContent).map((e) => e.textContent));
await page.setInputFiles("#req-vault", [vaultPath]);
await page.type("#req-passphrase", ONETIME_PASS);
await page.click("#request-submit");
await page.waitFor(() => !document.getElementById("request-result").hidden);
out.request = await page.evaluate(() => ({
  policy: document.getElementById("request-policy").textContent,
  fingerprint: document.getElementById("request-fingerprint").textContent,
  passphraseCleared: document.getElementById("req-passphrase").value === "",
}));
await page.click("#request-download");
const requestPath = fileOf("recovery.request", (await browser.waitForDownload({ filename: "recovery.request" })).bytes);
await page.click("#request-key-download");
const onetimePath = fileOf("onetime.key", (await browser.waitForDownload({ filename: "recovery-onetime.key" })).bytes);

// A second request for the same vault, so that one of its shares is "stale" for the first.
const stale = await page.evaluate(async (vaultBytes, keyBytes, pass) => {
  const { createClient } = await import("/api.js");
  const c = await createClient();
  const vault = new Uint8Array(vaultBytes);
  const req = await c.call("recoveryRequest", { vault, passphrase: pass });
  const offer = await c.call("openShare", { vault, keyFile: new Uint8Array(keyBytes), passphrase: pass, request: req.request });
  const share = await c.call("releaseShare", { offer: offer.offer });
  c.close();
  return Array.from(share.share);
}, setup.vault, setup.contactKeys[3], CONTACT_PASS);
const stalePath = fileOf("stale.share", stale);

// ---- the contacts help ----
const fingerprintTyped = out.request.fingerprint.toUpperCase().replace(/ /g, "-"); // read aloud with dashes, in capitals
const help = async (n, { passphrase = CONTACT_PASS, requestFile = requestPath } = {}) => {
  await go("help");
  await viewShown("help");
  if (await shown("help-released")) await page.click("#help-another");
  await page.setInputFiles("#help-vault", [vaultPath]);
  await page.setInputFiles("#help-request", [requestFile]);
  await page.setInputFiles("#help-key", [contactPaths[n - 1]]);
  await page.type("#help-passphrase", passphrase);
  await page.click("#help-submit");
};
await go("help");
await viewShown("help");
await page.click("#help-submit"); // nothing chosen
await page.waitFor(() => !document.querySelector("#field-help-vault .wds-error-text").hidden);
out.helpValidation = await page.evaluate(() => [...document.querySelectorAll("#help-form .wds-error-text")].filter((e) => !e.hidden && e.textContent).map((e) => e.textContent));

await help(1, { passphrase: "wrong passphrase here" });
await page.waitFor(() => !document.getElementById("help-error").hidden);
out.helpWrongPassphrase = { error: await text("help-error"), offerShown: await shown("help-offer") };

const shares = [];
for (const n of [1, 2, 3]) {
  await help(n);
  await page.waitFor(() => !document.getElementById("help-offer").hidden);
  const details = await page.evaluate(() => ({
    vault: document.getElementById("offer-vault").textContent,
    slot: document.getElementById("offer-slot").textContent,
    policy: document.getElementById("offer-policy").textContent,
    shareSet: document.getElementById("offer-shareset").textContent,
    fingerprint: document.getElementById("offer-fingerprint").textContent,
    passphraseCleared: document.getElementById("help-passphrase").value === "",
  }));
  if (n === 1) {
    out.offer = details;
    // Releasing needs the typed fingerprint: nothing, then a wrong one, are refused.
    await page.click("#offer-release");
    await page.waitFor(() => !document.querySelector("#field-offer-typed .wds-error-text").hidden);
    await page.type("#offer-typed", "0000 0000 0000 0000");
    await page.click("#offer-release");
    out.refusedWrong = { error: await page.evaluate(() => document.querySelector("#field-offer-typed .wds-error-text").textContent), releasedShown: await shown("help-released") };
    await page.evaluate(() => { document.getElementById("offer-typed").value = ""; });
  }
  out[`offer${n}`] = { slot: details.slot, matches: details.fingerprint === out.request.fingerprint };
  await page.type("#offer-typed", fingerprintTyped);
  await page.click("#offer-release");
  await page.waitFor(() => !document.getElementById("help-released").hidden);
  await page.click("#share-download");
  shares.push(fileOf(`share${n}.share`, (await browser.waitForDownload({ filename: "recovery.share" })).bytes));
}
// A request that is for another request's contact, or a wrong vault, is refused without releasing.
await help(4, { requestFile: shares[0] });
await page.waitFor(() => !document.getElementById("help-error").hidden);
out.helpBadRequest = { error: await text("help-error"), offerShown: await shown("help-offer") };

// Leaving the page discards an unreleased share: open one, leave, come back.
await help(5);
await page.waitFor(() => !document.getElementById("help-offer").hidden);
await go("status");
await viewShown("status");
await go("help");
await viewShown("help");
out.leftOffer = { offerShown: await shown("help-offer"), typedEmpty: await page.evaluate(() => document.getElementById("offer-typed").value === "") };

// ---- step 2: recover ----
const fillRecover = async (sharePaths, extra = {}) => {
  await go("recover");
  await viewShown("recover");
  await page.setInputFiles("#rec-vault", [vaultPath]);
  await page.setInputFiles("#rec-request", [requestPath]);
  await page.setInputFiles("#rec-key", [onetimePath]);
  await page.type("#rec-keypass", extra.keyPass ?? ONETIME_PASS);
  await page.setInputFiles("#rec-shares", sharePaths);
  await page.evaluate(() => { document.getElementById("rec-name").value = ""; });
  await page.type("#rec-name", "Recovered");
  await page.type("#rec-pass", NEW_PASS);
  await page.type("#rec-confirm", extra.confirm ?? NEW_PASS);
  await page.click("#recover-submit");
};
const failure = async () => {
  await page.waitFor(() => !document.getElementById("recover-error").hidden, { timeout: 30000 });
  return { error: await text("recover-error"), store: await storeState(), resultShown: await shown("recover-result") };
};

await go("recover");
await viewShown("recover");
await page.click("#recover-submit"); // nothing chosen
await page.waitFor(() => !document.querySelector("#field-rec-vault .wds-error-text").hidden);
out.recoverValidation = await page.evaluate(() => [...document.querySelectorAll("#recover-form .wds-error-text")].filter((e) => !e.hidden && e.textContent).map((e) => e.textContent));

await fillRecover(shares.slice(0, 2));
out.tooFew = await failure();
await fillRecover([shares[0], shares[1], stalePath]);
out.staleShare = await failure();
await fillRecover([shares[0], shares[1], vaultPath]);
out.notAShare = await failure();
await fillRecover(shares, { keyPass: "not the one time passphrase" });
out.wrongKeyPassphrase = await failure();

await fillRecover(shares);
await page.waitFor(() => !document.getElementById("recover-result").hidden, { timeout: 30000 });
out.recovered = await page.evaluate(() => ({
  policy: document.getElementById("recover-policy").textContent,
  summary: document.getElementById("recover-summary").textContent,
  continueDisabled: document.getElementById("recover-continue").disabled,
  passphrasesCleared: ["rec-keypass", "rec-pass", "rec-confirm"].every((id) => document.getElementById(id).value === ""),
  stepsHidden: getComputedStyle(document.getElementById("recover-steps")).display === "none",
}));
out.storedAfter = await storeState();
await page.click("#recover-key-download");
const newKey = await browser.waitForDownload({ filename: "Recovered.owner.key" });
await page.evaluate(() => { document.getElementById("recover-continue").scrollIntoView(); });
await page.waitFor(() => !document.getElementById("recover-continue").disabled);
await page.click("#recover-continue");
await viewShown("vault");
out.opened = await page.evaluate(() => ({
  name: document.getElementById("vault-name").textContent,
  policy: document.getElementById("vault-policy").textContent,
  items: [...document.querySelectorAll("#item-rows tr")].map((tr) => tr.dataset.itemName),
  contacts: [...document.querySelectorAll("#vault-contacts tr")].map((tr) => tr.children[1].textContent),
}));
await page.click('tr[data-item-name="github"] td:first-child button');
await page.waitFor(() => document.getElementById("item-view-drawer").shadowRoot.querySelector("dialog").open);
out.secretIntact = await page.evaluate(() => document.getElementById("view-secret").value);
await page.click("#item-view-drawer [data-wds-close].wds-btn--primary");
await page.waitFor(() => !document.getElementById("item-view-drawer").shadowRoot.querySelector("dialog").open);

// ---- the new owner key opens the stored vault after a reload; the old one no longer does ----
await go("vaults");
await page.reload();
await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 1);
out.storeKeyFile = (await storeState())[0].hasKeyFile;
await page.click("#vault-rows tr button.wds-btn--secondary");
await viewShown("unlock");
if (out.storeKeyFile) await page.select("#unlock-key-source", "file");
await page.setInputFiles("#unlock-keyfile", [fileOf("new-owner.key", newKey.bytes)]);
await page.type("#unlock-passphrase", NEW_PASS);
await page.click("#unlock-submit");
await viewShown("vault");
out.reopened = await page.evaluate(() => document.querySelectorAll("#item-rows tr").length);
out.oldKeyRejected = await page.evaluate(async (oldKey, pass) => {
  const { createClient } = await import("/api.js");
  const { openStore } = await import("/store.js");
  const c = await createClient();
  const s = await openStore();
  const [rec] = await s.list();
  const full = await s.get(rec.id);
  s.close();
  try {
    await c.call("unlock", { vault: full.bytes, keyFile: new Uint8Array(oldKey), passphrase: pass });
    return "opened";
  } catch (e) { return e.code; } finally { c.close(); }
}, setup.ownerKey, OWNER_PASS);

out.hiddenButVisible = await page.evaluate(() => [...document.querySelectorAll("[hidden]")].filter((e) => getComputedStyle(e).display !== "none").map((e) => e.id || e.tagName));

// ---- verdict ----
await new Promise((r) => setTimeout(r, 300));
out.violations = await page.violations();
out.exceptions = page.exceptions.map((e) => `${e.target} ${e.text.split("\n")[0]}`);
out.consoleErrors = page.console.filter((c) => ["error", "warning"].includes(c.type)).map((c) => c.text);
out.requests = page.requests.map((r) => ({ method: r.method, url: new URL(r.url).pathname + new URL(r.url).search, status: r.status, failed: r.failed, hasBody: r.postData !== null }));
await browser.close();
process.stdout.write("RESULT:" + JSON.stringify(out) + "\n", () => process.exit(0));
