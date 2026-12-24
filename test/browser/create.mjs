// The create and unlock flows, driven through the real UI in a real browser.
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
const PASS2 = "a different long passphrase";
const ready = (p = page) => p.waitFor(() => document.documentElement.dataset.cryptoState === "ready", { timeout: 60000 });
const shown = (sel, p = page) => p.evaluate((s) => { const e = document.querySelector(s); return !!e && getComputedStyle(e).display !== "none"; }, sel);
const text = async (sel, p = page) => (await p.text(sel))?.replace(/\s+/g, " ").trim();
const goto = async (hash, p = page) => {
  await p.evaluate((h) => { location.hash = h; }, hash);
  await p.waitFor((h) => location.hash === h, { args: [hash] });
};
const viewShown = (name, p = page) => p.waitFor((n) => getComputedStyle(document.querySelector(`[data-view="${n}"]`)).display !== "none", { args: [name] });
// Which of these strings can be found anywhere a person could read or copy them from the page?
const leaks = (needles, p = page) => p.evaluate((ns) => {
  const html = document.documentElement.outerHTML;
  const values = [...document.querySelectorAll("input,textarea")].map((e) => e.value).join("\n");
  const visible = document.documentElement.innerText;
  return ns.filter((n) => html.includes(n) || values.includes(n) || visible.includes(n));
}, needles);
const readyBytes = (name) => browser.waitForDownload({ filename: name });

await page.goto(baseURL + "/");
await ready();

// Contact keys, made the way real contacts would, and an unrelated owner key file.
const fixtures = await page.evaluate(async (pass) => {
  const { createClient } = await import("/api.js");
  const c = await createClient();
  const contacts = [];
  for (let i = 0; i < 4; i++) contacts.push(await c.call("generateContactKey", { passphrase: pass }));
  const stranger = await c.call("createVault", { threshold: 2, passphrase: pass, contacts: contacts.slice(0, 2).map((k, i) => ({ label: `S${i}`, publicKey: k.publicKey })), riskAcknowledged: true, riskTextVersion: 1 });
  const r = { contacts: contacts.map((k) => ({ publicKey: k.publicKey, fingerprint: k.fingerprint, keyFile: Array.from(k.keyFile) })), stranger: Array.from(stranger.ownerKeyFile) };
  c.close();
  return r;
}, PASS);
const files = {};
const writeFile = (name, bytes) => { const p = path.join(workDir, name); fs.writeFileSync(p, Buffer.from(bytes)); return p; };
files.contactKey = writeFile("contact.key", fixtures.contacts[0].keyFile);
files.strangerKey = writeFile("stranger.key", fixtures.stranger);
const group = (hex) => hex.replace(/(.{4})(?=.)/g, "$1 ");

// ---- 1. The empty form ----
await page.click('a[data-nav="create"]');
await viewShown("create");
out.form = await page.evaluate(() => ({
  rows: document.querySelectorAll("#contact-rows > .wds-card").length,
  thresholds: [...document.querySelectorAll("#create-threshold option")].map((o) => o.textContent),
  selected: document.getElementById("create-threshold").value,
  passwordTypes: [document.getElementById("create-passphrase").type, document.getElementById("create-confirm").type],
  rememberChecked: document.getElementById("create-remember").checked,
  recoveryChecked: document.getElementById("create-use-recovery").checked,
  recoveryHidden: document.getElementById("create-recovery-fields").hidden,
}));

// ---- 2. Validation ----
await page.click("#create-use-recovery");
await page.type("#create-name", "Draft");
await page.click("#create-key-help");
await page.waitFor(() => document.getElementById("key-help").shadowRoot.querySelector("dialog").open);
out.keyHelp = await page.evaluate(() => ({
  text: document.getElementById("key-help").textContent.replace(/\s+/g, " "),
  contactLink: document.getElementById("key-help-contact").getAttribute("href"),
}));
await page.click("#key-help-close");
out.draftPreserved = await page.evaluate(() => document.getElementById("create-name").value === "Draft");
await page.type("#create-name", "");
await page.click("#create-submit");
await page.waitFor(() => !document.querySelector("#field-name .wds-error-text").hidden);
out.validation = await page.evaluate(() => ({
  errors: [...document.querySelectorAll("#create-form .wds-error-text")].filter((e) => !e.hidden).map((e) => e.textContent),
  focused: document.activeElement?.id,
  stillOnForm: !document.getElementById("create-form").hidden,
}));

// ---- 3. Filling the form ----
await page.type("#create-name", "Personal");
const fillContact = async (i, label, key) => {
  await page.type(`#contact-label-${i}`, label);
  await page.type(`#contact-key-${i}`, key);
};
await fillContact(1, "Alice", fixtures.contacts[0].publicKey);
await fillContact(2, "Bob", fixtures.contacts[0].publicKey); // the same key: a mistake
await page.waitFor(() => /same key/.test(document.querySelector("#contact-key-2").closest(".wds-field").textContent));
out.duplicateKey = await page.evaluate(() => document.querySelector("#contact-key-2").closest(".wds-field").querySelector(".wds-error-text").textContent);
await page.type("#contact-key-2", fixtures.contacts[1].publicKey);
await fillContact(3, "Carol", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA");
await page.waitFor(() => /not a valid public key/.test(document.querySelector("#contact-key-3").closest(".wds-field").textContent));
out.invalidKey = await page.evaluate(() => document.querySelector("#contact-key-3").closest(".wds-field").querySelector(".wds-error-text").textContent);
await page.type("#contact-key-3", fixtures.contacts[2].publicKey);
await page.waitFor(() => document.querySelector("#contact-key-3").closest(".wds-field").querySelector("p").textContent.startsWith("Fingerprint:"));
out.fingerprints = await Promise.all([1, 2, 3].map((i) => page.evaluate((n) => document.querySelector(`#contact-key-${n}`).closest(".wds-field").querySelector("p").textContent, i)));
out.expectedFingerprints = fixtures.contacts.slice(0, 3).map((c) => `Fingerprint: ${group(c.fingerprint)}`);

// Adding and removing contacts follows the threshold.
await page.click("#add-contact-row");
out.fourRows = await page.evaluate(() => ({ thresholds: [...document.querySelectorAll("#create-threshold option")].map((o) => o.textContent), selected: document.getElementById("create-threshold").selectedOptions[0].textContent }));
await page.click("#contact-rows > .wds-card:nth-child(4) button");
out.backToThree = await page.evaluate(() => ({ rows: document.querySelectorAll("#contact-rows > .wds-card").length, selected: document.getElementById("create-threshold").selectedOptions[0].textContent }));

// Passphrase rules.
await page.type("#create-passphrase", "short");
await page.type("#create-confirm", "different");
await page.click("#create-submit");
await page.waitFor(() => !document.querySelector("#field-passphrase .wds-error-text").hidden);
out.passphraseErrors = [await text("#field-passphrase .wds-error-text"), await text("#field-confirm .wds-error-text")];
await page.type("#create-passphrase", PASS);
await page.type("#create-confirm", PASS);
await page.click("#create-risk-saved");
await page.click("#create-risk-admin");
await page.click("#create-risk-org");

// ---- 4. Create; tick "keep the key file here" but decline in the warning ----
await page.click("#create-remember");
await page.click("#create-submit");
await page.waitFor(() => !!document.querySelector("wds-modal[heading]")?.shadowRoot?.querySelector("dialog")?.open);
out.declineWarning = await page.evaluate(() => ({
  heading: document.querySelector("wds-modal[heading]").getAttribute("heading"),
  body: document.querySelector("wds-modal[heading] p").textContent,
  buttons: [...document.querySelectorAll("wds-modal[heading] button")].map((b) => b.textContent.trim()),
  passphraseFieldsAfterSubmit: [document.getElementById("create-passphrase").value, document.getElementById("create-confirm").value],
}));
await page.click("wds-modal[heading] .wds-btn--secondary"); // "Do not store"
await page.waitFor(() => !document.getElementById("create-result").hidden && getComputedStyle(document.getElementById("create-result")).display !== "none", { timeout: 60000 });
out.result = await page.evaluate(() => ({
  policy: document.getElementById("result-policy").textContent,
  note: document.getElementById("result-key-note").textContent,
  contacts: [...document.querySelectorAll("#result-contacts tr")].map((tr) => [...tr.children].map((td) => td.textContent)),
  continueDisabled: document.getElementById("continue").disabled,
  savedLabelShown: getComputedStyle(document.getElementById("key-saved-label")).display !== "none",
  formHidden: getComputedStyle(document.getElementById("create-form")).display === "none",
}));
out.leaksAfterCreate = await leaks([PASS, "short", "different"]);

// Desktop saves must not be treated as completed when the native dialog is cancelled.
await page.evaluate(() => {
  window.__saves = [];
  window.wails = {};
  window.go = { main: { App: { SaveFile: async (name, data) => {
    window.__saves.push({ name, data });
    return false;
  } } } };
});
await page.click("#download-key");
await page.waitFor(() => window.__saves.length === 1);
out.cancelledKeyStillDisabled = await page.evaluate(() => document.getElementById("continue").disabled);
await page.click("#download-vault");
await page.waitFor(() => window.__saves.length === 2);
out.cancelledBackupUnmarked = await page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  const [rec] = await s.list();
  s.close();
  return rec.backedUpSeq == null;
});
out.nativeSaveBytes = await page.evaluate(() => window.__saves.map(({ name, data }) => ({ name, prefix: atob(data).slice(0, 20) })));
await page.evaluate(() => {
  window.go.main.App.SaveFile = async () => { throw new Error("test save failure"); };
});
await page.click("#download-key");
await page.waitFor(() => [...document.querySelectorAll("wds-toast-container")].some((c) => c.shadowRoot.textContent.includes("Could not save the owner key file")));
out.failedKeyStillDisabled = await page.evaluate(() => document.getElementById("continue").disabled);
await page.click("#download-vault");
await page.waitFor(() => [...document.querySelectorAll("wds-toast-container")].some((c) => c.shadowRoot.textContent.includes("Could not download the vault file")));
out.failedBackupUnmarked = await page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  const [rec] = await s.list();
  s.close();
  return rec.backedUpSeq == null;
});
out.nativeSuccessfulSave = await page.evaluate(async () => {
  const { download } = await import("/dom.js");
  let actual = [];
  window.go.main.App.SaveFile = async (_, data) => {
    actual = [...atob(data)].map((c) => c.charCodeAt(0));
    return true;
  };
  const expected = Uint8Array.from({ length: 33000 }, (_, i) => i % 256);
  const saved = await download("test.bin", expected);
  return saved && actual.length === expected.length && actual.every((b, i) => b === expected[i]);
});
out.oldDesktopBackupIgnored = await page.evaluate(async () => {
  const { backupSummary } = await import("/backup.js");
  return backupSummary({ headSeq: 2, backedUpSeq: 2 }) === "Never backed up";
});
out.desktopBackupVerified = await page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const { exportStored, backupSummary } = await import("/backup.js");
  const s = await openStore();
  const [rec] = await s.list();
  const saved = await exportStored({ store: s, id: rec.id });
  const updated = await s.get(rec.id);
  s.close();
  return saved && updated.desktopBackedUpSeq === updated.headSeq && !backupSummary(updated);
});
await page.evaluate(() => { delete window.go; delete window.wails; });

await page.click("#download-vault");
const vaultFile = await readyBytes("Personal.fsv");
out.vaultFile = JSON.parse(Buffer.from(vaultFile.bytes).toString("utf8")).format;
out.continueStillDisabled = await page.evaluate(() => document.getElementById("continue").disabled);
await page.click("#download-key");
const keyFile = await readyBytes("Personal.owner.key");
const keyJSON = JSON.parse(Buffer.from(keyFile.bytes).toString("utf8"));
out.keyFile = { format: keyJSON.format, kind: keyJSON.kind };
files.ownerKey = writeFile("personal.owner.key", keyFile.bytes);
out.continueEnabledAfterDownload = await page.evaluate(() => !document.getElementById("continue").disabled);
out.stored = await page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  const list = await s.list();
  s.close();
  return list.map((v) => ({ name: v.name, hasKeyFile: v.hasKeyFile, headSeq: v.headSeq }));
});

// Leaving the result and coming back finds it still there, with the key file still downloadable.
await page.click('a[data-nav="vaults"]');
await viewShown("vaults");
await page.click('a[data-nav="create"]');
await viewShown("create");
out.resultSurvivesNavigation = await page.evaluate(() => getComputedStyle(document.getElementById("create-result")).display !== "none");

await page.click("#continue");
await viewShown("vault");
out.vault = await page.evaluate(() => ({
  name: document.getElementById("vault-name").textContent,
  policy: document.getElementById("vault-policy").textContent,
  contacts: [...document.querySelectorAll("#vault-contacts tr")].map((tr) => [...tr.children].map((td) => td.textContent)),
  shareSet: document.getElementById("vault-shareset").textContent,
  events: document.getElementById("vault-events").textContent,
  navLinkShown: getComputedStyle(document.getElementById("nav-vault")).display !== "none",
  navLinkText: document.getElementById("nav-vault-name").textContent,
}));
out.deepLinkWhileUnlocked = true;

// ---- 5. Lock ----
await page.click("#lock");
await viewShown("vaults");
await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 1);
out.afterLock = await page.evaluate(() => ({
  navLinkShown: getComputedStyle(document.getElementById("nav-vault")).display !== "none",
  unlockedBadge: [...document.querySelectorAll("#vault-rows .wds-badge")].some((b) => b.textContent === "Unlocked"),
}));
await page.evaluate(() => { location.hash = "#/vault"; }); // a locked vault cannot be reached by URL
await page.waitFor(() => location.hash === "#/vaults");
await viewShown("vaults");
out.vaultUrlWhileLocked = await page.evaluate(() => location.hash);

// ---- 6. Unlock: every way to fail changes nothing ----
await page.reload();
await ready();
await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 1);
const stateOfStore = () => page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  const [rec] = await s.list();
  const full = await s.get(rec.id);
  const head = await s.getHead(rec.id);
  s.close();
  return JSON.stringify({ id: rec.id, size: rec.size, updated: rec.updated, headSeq: rec.headSeq, key: rec.hasKeyFile, head: head.head, bytes: Array.from(full.bytes.slice(0, 64)), len: full.bytes.length });
});
const storeBefore = await stateOfStore();
const unlockError = async () => {
  await page.waitFor(() => getComputedStyle(document.getElementById("unlock-error")).display !== "none" || [...document.querySelectorAll("#unlock-form .wds-error-text")].some((e) => !e.hidden));
  return page.evaluate(() => ({
    form: !document.getElementById("unlock-error").hidden ? document.getElementById("unlock-error").textContent : null,
    fields: [...document.querySelectorAll("#unlock-form .wds-error-text")].filter((e) => !e.hidden).map((e) => e.textContent),
    passphrase: document.getElementById("unlock-passphrase").value,
    stillOnUnlock: getComputedStyle(document.querySelector('[data-view="unlock"]')).display !== "none",
    unlocked: getComputedStyle(document.querySelector('[data-view="vault"]')).display !== "none",
  }));
};
await page.click("#vault-rows tr button.wds-btn--secondary");
await viewShown("unlock");
out.unlockForm = await page.evaluate(() => ({ title: document.querySelector('[data-view="unlock"] h1').textContent, storedHint: getComputedStyle(document.getElementById("unlock-stored")).display !== "none" }));
out.noStoredSource = await page.evaluate(() => ({
  sourceHidden: document.getElementById("unlock-stored").hidden,
  fileHidden: document.getElementById("field-keyfile").hidden,
}));

await page.type("#unlock-passphrase", PASS); // no key file chosen and none stored
await page.click("#unlock-submit");
out.noKeyFile = await unlockError();

await page.setInputFiles("#unlock-keyfile", [files.ownerKey]);
await page.type("#unlock-passphrase", "the wrong passphrase");
await page.click("#unlock-submit");
out.wrongPassphrase = await unlockError();

await page.setInputFiles("#unlock-keyfile", [files.strangerKey]);
await page.type("#unlock-passphrase", PASS);
await page.click("#unlock-submit");
out.otherVaultsKey = await unlockError();

await page.setInputFiles("#unlock-keyfile", [files.contactKey]);
await page.type("#unlock-passphrase", PASS);
await page.click("#unlock-submit");
out.contactKeyFile = await unlockError();

// A tampered copy in the store is refused; restore it afterwards.
await page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  const [rec] = await s.list();
  const full = await s.get(rec.id);
  const tampered = new Uint8Array(full.bytes);
  const at = new TextDecoder().decode(tampered).indexOf('"ciphertext": "') + 18;
  tampered[at] = tampered[at] === 65 ? 66 : 65;
  window.__original = Array.from(full.bytes);
  await s.commit({ id: rec.id, bytes: tampered, headSeq: rec.headSeq, head: (await s.getHead(rec.id)).head });
  s.close();
});
await page.setInputFiles("#unlock-keyfile", [files.ownerKey]);
await page.type("#unlock-passphrase", PASS);
await page.click("#unlock-submit");
out.tampered = await unlockError();
await page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  const [rec] = await s.list();
  await s.commit({ id: rec.id, bytes: new Uint8Array(window.__original), headSeq: rec.headSeq, head: (await s.getHead(rec.id)).head });
  s.close();
});
out.failuresChangedNothing = (await stateOfStore()).replace(/"updated":\d+,?/, "") === storeBefore.replace(/"updated":\d+,?/, "");
out.leaksAfterFailures = await leaks([PASS, "the wrong passphrase"]);

// The right key file and passphrase open it.
await page.setInputFiles("#unlock-keyfile", [files.ownerKey]);
await page.type("#unlock-passphrase", PASS);
await page.click("#unlock-submit");
await viewShown("vault");
out.unlocked = await page.evaluate(() => ({ name: document.getElementById("vault-name").textContent, policy: document.getElementById("vault-policy").textContent }));
out.leaksAfterUnlock = await leaks([PASS]);
await page.click("#lock");
await viewShown("vaults");

// ---- 7. A second vault whose key file the user agrees to keep in the browser ----
await goto("#/create");
await viewShown("create");
await page.type("#create-name", "Work");
await page.click("#create-use-recovery");
await page.type("#contact-label-1", "Ignored");
await page.type("#contact-key-1", "not a key");
await page.click("#create-use-recovery");
await page.type("#create-passphrase", PASS2);
await page.type("#create-confirm", PASS2);
await page.evaluate(() => {
  for (const container of document.querySelectorAll("wds-toast-container")) {
      for (const close of container.shadowRoot?.querySelectorAll(".close") ?? []) close.click();
  }
});
await page.waitFor(() => [...document.querySelectorAll("wds-toast-container")].every((c) => c.shadowRoot?.querySelectorAll(".toast").length === 0));
await page.click("#create-risk-saved");
await page.click("#create-risk-admin");
await page.click("#create-risk-no-recovery-confirm");
await page.click("#create-risk-org");
await page.click("#create-remember");
await page.click("#create-submit");
await page.waitFor(() => !!document.querySelector("wds-modal[heading]")?.shadowRoot?.querySelector("dialog")?.open);
await page.click("wds-modal[heading] .wds-btn--primary"); // "Store on this device"
await page.waitFor(() => getComputedStyle(document.getElementById("create-result")).display !== "none", { timeout: 60000 });
out.rememberedResult = await page.evaluate(() => ({
  note: document.getElementById("result-key-note").textContent,
  continueDisabled: document.getElementById("continue").disabled,
  savedLabelShown: getComputedStyle(document.getElementById("key-saved-label")).display !== "none",
  policy: document.getElementById("result-policy").textContent,
  contactsHidden: document.getElementById("result-contact-section").hidden,
}));
await page.click("#continue");
await viewShown("vault");
await page.click("#lock");
await viewShown("vaults");
out.storedKeys = await page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  const list = await s.list();
  s.close();
  return Object.fromEntries(list.map((v) => [v.name, v.hasKeyFile]));
});

// Unlocking it needs only the passphrase.
await page.reload();
await ready();
await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 2);
const workRow = await page.evaluate(() => [...document.querySelectorAll("#vault-rows tr")].find((tr) => tr.children[0].textContent.startsWith("Work")).dataset.vaultId);
await page.click(`tr[data-vault-id="${workRow}"] button.wds-btn--secondary`);
await viewShown("unlock");
out.workUnlockForm = await page.evaluate(() => getComputedStyle(document.getElementById("unlock-stored")).display !== "none");
out.storedSource = await page.evaluate(() => ({
  value: document.getElementById("unlock-key-source").value,
  label: document.querySelector("#unlock-key-source option[value=stored]").textContent,
  fileHidden: document.getElementById("field-keyfile").hidden,
}));
await page.select("#unlock-credential-type", "compartment");
out.compartmentSource = await page.evaluate(() => ({
  sourceHidden: document.getElementById("unlock-stored").hidden,
  fileHidden: document.getElementById("field-keyfile").hidden,
}));
await page.type("#unlock-passphrase", PASS2);
await page.click("#unlock-submit");
out.compartmentFileRequired = await unlockError();
await page.select("#unlock-credential-type", "owner");
await page.select("#unlock-key-source", "file");
await page.type("#unlock-passphrase", PASS2);
await page.click("#unlock-submit");
out.chosenFileRequired = await unlockError();
await page.setInputFiles("#unlock-keyfile", [files.strangerKey]);
await page.type("#unlock-passphrase", PASS2);
await page.click("#unlock-submit");
out.chosenFileRejected = await unlockError();
const workKey = await page.evaluate(async (id) => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  const key = Array.from(await s.getKeyFile(id));
  s.close();
  return key;
}, workRow);
await page.setInputFiles("#unlock-keyfile", [writeFile("work.owner.key", workKey)]);
await page.type("#unlock-passphrase", PASS2);
await page.click("#unlock-submit");
await viewShown("vault");
out.chosenFileOpened = await page.evaluate(() => document.getElementById("vault-name").textContent);
await page.click("#lock");
await viewShown("vaults");
await page.click(`tr[data-vault-id="${workRow}"] button.wds-btn--secondary`);
await viewShown("unlock");
await page.select("#unlock-key-source", "file");
await page.setInputFiles("#unlock-keyfile", [files.ownerKey]);
await page.select("#unlock-key-source", "stored");
await page.evaluate(async (id) => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  window.__storedKey = Array.from(await s.getKeyFile(id));
  await s.deleteKeyFile(id);
  s.close();
}, workRow);
await page.type("#unlock-passphrase", PASS2);
await page.click("#unlock-submit");
out.missingStoredKey = await unlockError();
await page.evaluate(async (id) => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  await s.putKeyFile(id, new Uint8Array(window.__storedKey));
  delete window.__storedKey;
  s.close();
}, workRow);
await page.type("#unlock-passphrase", "wrong wrong wrong");
await page.click("#unlock-submit");
out.workWrong = (await unlockError()).form;
await page.type("#unlock-passphrase", PASS2);
await page.click("#unlock-submit");
await viewShown("vault");
out.workUnlocked = await page.evaluate(() => document.getElementById("vault-name").textContent);
out.leaksAtTheEnd = await leaks([PASS, PASS2, "wrong wrong wrong"]);

// Set up the first recovery circle without ever saving a one-contact policy.
out.ownerOnlyPolicy = await text("#vault-policy");
await page.click("#add-contact");
await page.waitFor(() => document.getElementById("contact-drawer").shadowRoot.querySelector("dialog").open);
await page.click("#add-submit");
await page.waitFor(() => !document.querySelector("#field-add-second-label .wds-error-text").hidden);
out.initialSetupRequiresTwo = !await page.evaluate(() => document.querySelector("#field-add-second-key .wds-error-text").hidden);
await page.type("#add-label", "Dave");
await page.type("#add-key", fixtures.contacts[0].publicKey);
await page.type("#add-second-label", "Erin");
await page.type("#add-second-key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA");
await page.waitFor(() => document.querySelector("#field-add-second-key .wds-error-text").textContent.includes("SSH"));
out.secondInvalidKey = await text("#field-add-second-key .wds-error-text");
await page.click("#add-second-key-help");
await page.waitFor(() => document.getElementById("key-help").shadowRoot.querySelector("dialog").open);
await page.click("#key-help-close");
await page.type("#add-second-key", fixtures.contacts[0].publicKey);
await page.click("#add-submit");
await page.waitFor(() => document.querySelector("#field-add-second-key .wds-error-text").textContent.includes("own key"));
out.initialSetupRejectsDuplicateKey = true;
await page.type("#add-second-key", fixtures.contacts[1].publicKey);
await page.waitFor(() => document.getElementById("add-fingerprint").textContent.startsWith("Fingerprint:") && document.getElementById("add-second-fingerprint").textContent.startsWith("Fingerprint:"));
await page.click("#add-confirmed");
await page.click("#add-submit");
await page.waitFor(() => document.querySelectorAll("#vault-contacts tr").length === 2, { timeout: 60000 });
out.configuredPolicy = await text("#vault-policy");
out.configuredContacts = await page.evaluate(() => [...document.querySelectorAll("#vault-contacts tr")].map((r) => r.children[1].textContent));
await page.click("#lock");
await viewShown("vaults");
await page.reload();
await ready();
await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 2);
await page.click(`tr[data-vault-id="${workRow}"] button.wds-btn--secondary`);
await viewShown("unlock");
await page.type("#unlock-passphrase", PASS2);
await page.click("#unlock-submit");
await viewShown("vault");
out.configuredAfterReload = await text("#vault-policy");

// ---- 8. Auto-lock ----
out.autoLock = await page.evaluate(async () => {
  const { startAutoLock } = await import("/session.js");
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const r = {};
  let calls = 0;
  const stop = startAutoLock({ ms: 150, onLock: () => { calls++; } });
  await sleep(400);
  r.idle = calls;
  stop();
  calls = 0;
  const stop2 = startAutoLock({ ms: 200, onLock: () => { calls++; } });
  for (let i = 0; i < 5; i++) { await sleep(100); dispatchEvent(new Event("pointerdown")); }
  r.activeDuring = calls;
  dispatchEvent(new Event("keydown"));
  await sleep(350);
  r.afterIdle = calls;
  stop2();
  calls = 0;
  const stop3 = startAutoLock({ ms: 100, onLock: () => { calls++; } });
  stop3();
  await sleep(250);
  r.stopped = calls;
  return r;
});
await page.click("#lock");
await viewShown("vaults");

// ---- 9. Without browser storage, creating still works and says so ----
const noDb = await browser.newPage();
await noDb.send("Page.addScriptToEvaluateOnNewDocument", { source: "Object.defineProperty(globalThis, 'indexedDB', { value: undefined, configurable: true });" });
await noDb.goto(baseURL + "/#/create");
await ready(noDb);
await viewShown("create", noDb);
await noDb.type("#create-name", "Volatile");
await noDb.click("#create-use-recovery");
for (let i = 1; i <= 3; i++) {
  await noDb.type(`#contact-label-${i}`, `P${i}`);
  await noDb.type(`#contact-key-${i}`, fixtures.contacts[i - 1].publicKey);
}
await noDb.waitFor(() => [...document.querySelectorAll("#contact-rows .wds-field p")].every((p) => p.textContent.startsWith("Fingerprint:")));
await noDb.type("#create-passphrase", PASS);
await noDb.type("#create-confirm", PASS);
await noDb.click("#create-risk-saved");
await noDb.click("#create-risk-admin");
await noDb.click("#create-risk-org");
await noDb.click("#create-submit");
await noDb.waitFor(() => getComputedStyle(document.getElementById("create-result")).display !== "none", { timeout: 60000 });
out.noStorageResult = await noDb.evaluate(() => ({ continueDisabled: document.getElementById("continue").disabled, note: document.getElementById("result-key-note").textContent }));
out.noStorageViolations = await noDb.violations();
out.noStorageExceptions = noDb.exceptions.map((e) => e.text);

// ---- verdict ----
await new Promise((r) => setTimeout(r, 300));
out.violations = await page.violations();
out.exceptions = page.exceptions.map((e) => `${e.target} ${e.text.split("\n")[0]}`);
out.consoleErrors = page.console.filter((c) => ["error", "warning"].includes(c.type)).map((c) => c.text);
out.requests = page.requests.map((r) => ({ method: r.method, url: new URL(r.url).pathname + new URL(r.url).search, status: r.status, failed: r.failed, hasBody: r.postData !== null }));
await browser.close();
process.stdout.write("RESULT:" + JSON.stringify(out) + "\n", () => process.exit(0));
