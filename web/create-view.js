// The "Create vault" screen: contacts, threshold, owner passphrase; then the result
// with the owner key file to save and the fingerprints to confirm out of band.

import { $, download, el, fileSafe, groupHex, setFieldError } from "/dom.js";
import { describeError } from "/messages.js";
import { setSession } from "/session.js";
import { KEY_FILE_WARNING, saveVault } from "/vaults.js";
import { confirm } from "/wds/wds.js";
import { notify } from "/notify.js";
import { backupBytes } from "/backup.js";

const MIN_CONTACTS = 2;
const MAX_CONTACTS = 16;
const MIN_PASSPHRASE = 12;

export function initCreateView({ client, store, navigate }) {
  let rows = []; // { node, label, key, status, fingerprint, valid, token }
  let result = null; // what the result panel shows; its key file bytes are wiped on leaving

  const unavailable = !client;
  $("create-unavailable").hidden = !unavailable;
  $("create-form").hidden = unavailable;
  if (unavailable) return { enter() {} };

  // ---- contacts ----
  function addRow() {
    if (rows.length >= MAX_CONTACTS) return;
    const row = { fingerprint: "", valid: false, token: 0 };
    const label = el("input", { className: "wds-input", maxLength: 64, autocomplete: "off" });
    const key = el("textarea", { className: "wds-textarea", rows: 3, spellcheck: false, autocomplete: "off" });
    const keyHelp = el("a", { href: "#key-help", textContent: "How to create a compatible key" });
    keyHelp.setAttribute("data-key-help", "");
    const status = el("p", { className: "wds-text-sm wds-text-muted" });
    const labelField = el("div", { className: "wds-field" }, el("label", { className: "wds-label wds-label--required" }), label, el("span", { className: "wds-error-text", hidden: true }));
    const keyField = el("div", { className: "wds-field" }, el("label", { className: "wds-label wds-label--required" }), key, el("span", { className: "wds-hint" }, keyHelp), status, el("span", { className: "wds-error-text", hidden: true }));
    const remove = el("button", { type: "button", className: "wds-btn wds-btn--ghost wds-btn--sm", textContent: "Remove" });
    const header = el("div", { className: "wds-cluster wds-gap-sm" }, el("strong", {}), el("span", { className: "wds-navbar-spacer" }), remove);
    const node = el("div", { className: "wds-card" }, el("div", { className: "wds-card-body wds-stack wds-gap-sm" }, header, labelField, keyField));
    Object.assign(row, { node, label, key, keyHelp, status, labelField, keyField, header });
    rows.push(row);
    $("contact-rows").append(node);

    label.addEventListener("input", () => setFieldError(labelField, null));
    let timer;
    key.addEventListener("input", () => {
      row.valid = false;
      row.fingerprint = "";
      status.textContent = key.value.trim() ? "Checking…" : "";
      setFieldError(keyField, null);
      clearTimeout(timer);
      timer = setTimeout(() => checkKey(row), 200);
    });
    remove.addEventListener("click", () => {
      if (rows.length <= MIN_CONTACTS) return;
      rows = rows.filter((r) => r !== row);
      node.remove();
      renumber();
    });
    renumber();
  }

  async function checkKey(row) {
    const text = row.key.value.trim();
    const token = ++row.token;
    if (!text) { row.status.textContent = ""; return; }
    try {
      const { fingerprint } = await client.call("fingerprint", { publicKey: text });
      if (token !== row.token) return; // the text changed while we were asking
      row.valid = true;
      row.fingerprint = fingerprint;
      row.status.textContent = `Fingerprint: ${groupHex(fingerprint)}`;
      const dup = rows.find((r) => r !== row && r.fingerprint === fingerprint);
      if (dup) {
        row.valid = false;
        setFieldError(row.keyField, "This is the same key as another contact. Each contact needs their own key.");
      }
    } catch (err) {
      if (token !== row.token) return;
      row.status.textContent = "";
      setFieldError(row.keyField, "That is not a valid public key. Paste the entire ForeverSafe recovery public key; SSH keys are not supported.");
    }
  }

  function renumber() {
    rows.forEach((r, i) => {
      r.header.firstChild.textContent = `Contact ${i + 1}`;
      r.labelField.firstChild.textContent = "Name";
      r.keyField.firstChild.textContent = "Public key";
      r.label.id = `contact-label-${i + 1}`;
      r.key.id = `contact-key-${i + 1}`;
      r.keyHelp.id = i === 0 ? "create-key-help" : `create-key-help-${i + 1}`;
      r.labelField.firstChild.htmlFor = r.label.id;
      r.keyField.firstChild.htmlFor = r.key.id;
      r.header.lastChild.hidden = rows.length <= MIN_CONTACTS;
    });
    $("add-contact-row").hidden = rows.length >= MAX_CONTACTS;
    rebuildThreshold();
  }

  function rebuildThreshold() {
    const select = $("create-threshold");
    const n = rows.length;
    const previous = Number(select.value) || 0;
    const wanted = previous >= 2 && previous <= n ? previous : Math.min(n, Math.max(2, Math.floor(n / 2) + 1));
    select.replaceChildren(...Array.from({ length: n - 1 }, (_, i) => {
      const k = i + 2;
      return el("option", { value: String(k), textContent: `${k} of ${n}`, selected: k === wanted });
    }));
    updateThresholdHint();
  }

  function updateThresholdHint() {
    const k = Number($("create-threshold").value);
    const n = rows.length;
    $("threshold-hint").textContent =
      `Any ${k} of your ${n} contacts together can recover the vault; ${k - 1} or fewer cannot. ` +
      `Up to ${n - k} can be unavailable and recovery still works.`;
  }
  $("create-threshold").addEventListener("change", updateThresholdHint);
  $("add-contact-row").addEventListener("click", addRow);
  $("create-use-recovery").addEventListener("change", () => {
    $("create-recovery-fields").hidden = !$("create-use-recovery").checked;
    updateRiskStatement();
  });
  function updateRiskStatement() {
    $("create-risk-no-recovery").hidden = $("create-use-recovery").checked;
  }
  for (const id of ["create-name", "create-passphrase", "create-confirm"]) {
    $(id).addEventListener("input", () => setFieldError($(id).closest(".wds-field"), null));
  }

  // ---- reset ----
  function reset() {
    wipeResult();
    $("create-form").hidden = false;
    $("create-result").hidden = true;
    $("create-form").reset();
    $("create-recovery-fields").hidden = true;
    updateRiskStatement();
    $("create-risk-error").hidden = true;
    rows = [];
    $("contact-rows").replaceChildren();
    for (let i = 0; i < 3; i++) addRow();
    setFieldError($("field-name"), null);
    setFieldError($("field-passphrase"), null);
    setFieldError($("field-confirm"), null);
    $("contacts-error").hidden = true;
    $("create-error").hidden = true;
    $("create-status").textContent = "";
    $("create-submit").disabled = false;
  }

  function wipeResult() {
    if (result) result.ownerKeyFile.fill(0);
    result = null;
  }

  // ---- submit ----
  async function validate() {
    let first = null;
    const fail = (field, message) => { setFieldError(field, message); first ??= field; };
    const name = $("create-name").value.trim();
    if (!name) fail($("field-name"), "Give the vault a name.");
    const activeRows = $("create-use-recovery").checked ? rows : [];
    for (const r of activeRows) {
      if (!r.label.value.trim()) fail(r.labelField, "Give this contact a name.");
      if (!r.key.value.trim()) fail(r.keyField, "Paste this contact's public key.");
      else {
        await checkKey(r); // make sure the latest text was checked
        if (!r.valid && !r.keyField.querySelector(".wds-error-text").textContent) fail(r.keyField, "That is not a valid public key.");
        else if (!r.valid) first ??= r.keyField;
      }
    }
    const names = activeRows.map((r) => r.label.value.trim().toLowerCase());
    activeRows.forEach((r, i) => { if (r.label.value.trim() && names.indexOf(names[i]) !== i) fail(r.labelField, "Two contacts have the same name."); });
    const pass = $("create-passphrase").value;
    if (pass.length < MIN_PASSPHRASE) fail($("field-passphrase"), `Use at least ${MIN_PASSPHRASE} characters.`);
    if ($("create-confirm").value !== pass) fail($("field-confirm"), "The passphrases do not match.");
    const riskIds = ["create-risk-saved", "create-risk-admin", "create-risk-org"];
    if (!$("create-use-recovery").checked) riskIds.push("create-risk-no-recovery-confirm");
    if (riskIds.some((id) => !$(id).checked)) {
      $("create-risk-error").textContent = "Tick every owner-responsibility statement before creating the vault.";
      $("create-risk-error").hidden = false;
      first ??= $("create-risk-section");
    } else {
      $("create-risk-error").hidden = true;
    }
    first?.querySelector("input, textarea, select")?.focus();
    return first === null;
  }

  $("create-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("create-error").hidden = true;
    if (!(await validate())) return;

    const name = $("create-name").value.trim();
    const useRecovery = $("create-use-recovery").checked;
    const threshold = useRecovery ? Number($("create-threshold").value) : 0;
    const contacts = useRecovery ? rows.map((r) => ({ label: r.label.value.trim(), publicKey: r.key.value.trim() })) : [];
    let passphrase = $("create-passphrase").value;
    // The passphrase leaves the page as soon as it is captured: nothing keeps showing it.
    $("create-passphrase").value = "";
    $("create-confirm").value = "";

    let remember = false;
    if ($("create-remember").checked) remember = await confirm(KEY_FILE_WARNING);

    $("create-submit").disabled = true;
    $("create-status").textContent = "Creating the vault. Deriving keys takes about a second…";
    try {
      const created = await client.call("createVault", {
        threshold,
        passphrase,
        contacts,
        riskAcknowledged: true,
        riskTextVersion: 1,
      });
      passphrase = null;
      const saved = store ? await saveVault({ client, store, bytes: created.vault, name }) : null;
      if (saved && remember) await store.putKeyFile(saved.id, created.ownerKeyFile);
      const id = saved ? saved.id : (await client.call("verifyVault", { vault: created.vault })).vaultId;
      setSession({ id, name, session: created.session, policy: created.policy, contacts: created.contacts, items: created.items, compartments: created.compartments });
      result = { id, name, vault: created.vault, ownerKeyFile: created.ownerKeyFile, contacts: created.contacts, policy: created.policy,
        stored: Boolean(saved), remembered: Boolean(saved && remember), downloaded: false };
      showResult();
    } catch (err) {
      $("create-error").textContent = describeError(err);
      $("create-error").hidden = false;
      $("create-submit").disabled = false;
      $("create-status").textContent = "";
    }
  });

  // ---- result ----
  function showResult() {
    const r = result;
    $("create-form").hidden = true;
    $("create-result").hidden = false;
    $("result-policy").textContent = r.policy.total ? `${r.policy.threshold} of ${r.policy.total} recovery contacts` : "No recovery contacts";
    $("result-contact-section").hidden = !r.policy.total;
    $("result-key-note").textContent = !r.policy.total
      ? (r.remembered ? "A copy is stored in this browser, protected by your passphrase. Download another copy and keep it safe. " : "This is the only copy of your owner key file. Save it somewhere safe. ") +
        "Without your owner key file or its passphrase, this vault is permanently inaccessible. No recovery contacts are configured."
      : r.remembered
      ? "A copy is stored in this browser, protected by your passphrase. Download another copy anyway: if the browser clears its data this is the only one you would otherwise have, and without it only your recovery contacts can open the vault."
      : "This is the only copy of your owner key file. Without it and your passphrase, only your recovery contacts can open this vault.";
    $("result-contacts").replaceChildren(...r.contacts.map((c) => el("tr", {},
      el("td", { textContent: String(c.index) }),
      el("td", { textContent: c.label }),
      el("td", { className: "wds-text-sm", textContent: groupHex(c.fingerprint) }))));
    $("key-saved").checked = false;
    $("key-saved-label").hidden = r.remembered;
    updateContinue();
  }

  const updateContinue = () => {
    $("continue").disabled = !(result && (result.downloaded || result.remembered || $("key-saved").checked));
  };
  $("key-saved").addEventListener("change", updateContinue);
  $("download-key").addEventListener("click", async () => {
    if (!result) return;
    const r = result;
    try {
      if (await download(`${fileSafe(r.name)}.owner.key`, r.ownerKeyFile) && result === r) {
        r.downloaded = true;
        updateContinue();
      }
    } catch (err) {
      notify.error("Could not save the owner key file", { message: describeError(err) });
    }
  });
  $("download-vault").addEventListener("click", async () => {
    if (!result) return;
    try {
      await backupBytes({ client, store, name: result.name, bytes: result.vault });
    } catch (err) {
      notify.error("Could not download the vault file", { message: describeError(err) });
    }
  });
  $("continue").addEventListener("click", () => {
    wipeResult();
    notify.success("Vault created and unlocked");
    navigate("vault");
  });

  // Entering the screen shows a pending result again (its key file is still in memory) or a fresh form.
  const enter = () => { if (result) showResult(); else reset(); };
  reset();
  return { enter };
}
