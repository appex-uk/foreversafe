// The recovery circle of the open vault, and adding a contact. Adding re-splits the
// vault secret under a new share set and does not revoke anyone (docs/format.md).

import { $, el, groupHex, setFieldError } from "/dom.js";
import { backupBytes } from "/backup.js";
import { describeError } from "/messages.js";
import { currentSession, pendingSave } from "/session.js";
import { notify } from "/notify.js";

const MAX_CONTACTS = 16;

export function initContactsView({ client, store, persist, onBackedUp = () => {} }) {
  let added = null; // { id, bytes } of the last change, kept so the updated file can be downloaded
  let checked = { valid: false, fingerprint: "", token: 0 };
  let second = { valid: false, fingerprint: "", token: 0 };

  function render() {
    const s = currentSession();
    $("vault-contacts").replaceChildren(...(s?.contacts ?? []).map((c) => el("tr", {},
      el("td", { textContent: String(c.index) }),
      el("td", { textContent: c.label }),
      el("td", { className: "wds-text-sm", textContent: groupHex(c.fingerprint) }))));
    $("add-contact").disabled = !s || s.contacts.length >= MAX_CONTACTS;
    $("contact-added").hidden = !(added && s && added.id === s.id);
  }

  /** Forgets the last change; called when the vault locks. */
  function clear() { added = null; $("contact-added").hidden = true; }

  // ---- form ----
  function thresholdOptions() {
    const s = currentSession();
    const n = s.policy.total ? s.policy.total + 1 : 2;
    const select = $("add-threshold");
    select.replaceChildren(...Array.from({ length: n - 1 }, (_, i) => {
      const k = i + 2;
      return el("option", { value: String(k), textContent: `${k} of ${n}`, selected: k === s.policy.threshold });
    }));
    updateThresholdHint();
  }

  function updateThresholdHint() {
    const s = currentSession();
    if (!s) return;
    const k = Number($("add-threshold").value);
    const n = s.policy.total ? s.policy.total + 1 : 2;
    $("add-threshold-hint").textContent = !s.policy.total
      ? "Both contacts are needed to recover the vault."
      : k === s.policy.threshold
      ? `The threshold stays at ${k}. Any ${k} of the ${n} contacts together can recover the vault.`
      : `The threshold changes from ${s.policy.threshold} to ${k}. Any ${k} of the ${n} contacts together can recover the vault.`;
  }
  $("add-threshold").addEventListener("change", updateThresholdHint);

  for (const id of ["add-label", "add-key", "add-second-label", "add-second-key", "add-confirmed"]) {
    $(id).addEventListener("input", () => setFieldError($(id).closest(".wds-field"), null));
  }
  $("add-confirmed").addEventListener("change", () => setFieldError($("field-add-confirmed"), null));

  let timer;
  $("add-key").addEventListener("input", () => {
    checked = { valid: false, fingerprint: "", token: checked.token + 1 };
    $("add-fingerprint").textContent = $("add-key").value.trim() ? "Checking…" : "";
    clearTimeout(timer);
    timer = setTimeout(checkKey, 200);
  });

  async function checkKey() {
    const text = $("add-key").value.trim();
    const token = ++checked.token;
    if (!text) { $("add-fingerprint").textContent = ""; return; }
    try {
      const { fingerprint } = await client.call("fingerprint", { publicKey: text });
      if (token !== checked.token) return;
      const dup = currentSession()?.contacts.find((c) => c.fingerprint === fingerprint);
      if (dup) {
        $("add-fingerprint").textContent = "";
        setFieldError($("field-add-key"), `This is the same key as ${dup.label}. Each contact needs their own key.`);
        return;
      }
      checked = { valid: true, fingerprint, token };
      $("add-fingerprint").textContent = `Fingerprint: ${groupHex(fingerprint)}`;
    } catch {
      if (token !== checked.token) return;
      $("add-fingerprint").textContent = "";
      setFieldError($("field-add-key"), "That is not a valid public key. Paste the entire ForeverSafe recovery public key; SSH keys are not supported.");
    }
  }

  let secondTimer;
  $("add-second-key").addEventListener("input", () => {
    second = { valid: false, fingerprint: "", token: second.token + 1 };
    $("add-second-fingerprint").textContent = $("add-second-key").value.trim() ? "Checking…" : "";
    clearTimeout(secondTimer);
    secondTimer = setTimeout(checkSecondKey, 200);
  });

  async function checkSecondKey() {
    const text = $("add-second-key").value.trim();
    const token = ++second.token;
    if (!text) { $("add-second-fingerprint").textContent = ""; return; }
    try {
      const { fingerprint } = await client.call("fingerprint", { publicKey: text });
      if (token !== second.token) return;
      if (fingerprint === checked.fingerprint) {
        second.valid = false;
        $("add-second-fingerprint").textContent = "";
        setFieldError($("field-add-second-key"), "Each contact needs their own key.");
        return;
      }
      second = { valid: true, fingerprint, token };
      $("add-second-fingerprint").textContent = `Fingerprint: ${groupHex(fingerprint)}`;
      setFieldError($("field-add-second-key"), null);
    } catch {
      if (token !== second.token) return;
      second.valid = false;
      $("add-second-fingerprint").textContent = "";
      setFieldError($("field-add-second-key"), "That is not a valid public key. Paste the entire ForeverSafe recovery public key; SSH keys are not supported.");
    }
  }

  function openForm() {
    const s = currentSession();
    if (!s) return;
    $("contact-add-form").reset();
    checked = { valid: false, fingerprint: "", token: checked.token + 1 };
    second = { valid: false, fingerprint: "", token: second.token + 1 };
    $("add-fingerprint").textContent = "";
    $("add-second-fingerprint").textContent = "";
    $("add-second-contact").hidden = s.policy.total !== 0;
    for (const f of ["field-add-label", "field-add-key", "field-add-second-label", "field-add-second-key", "field-add-confirmed"]) setFieldError($(f), null);
    $("add-error").hidden = true;
    $("add-submit").disabled = false;
    thresholdOptions();
    $("contact-drawer").open();
    $("add-label").focus();
  }
  $("add-contact").addEventListener("click", openForm);

  $("contact-add-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const s = currentSession();
    if (!s) return;
    $("add-error").hidden = true;
    const label = $("add-label").value.trim();
    const publicKey = $("add-key").value.trim();
    const firstSetup = s.policy.total === 0;
    const secondLabel = $("add-second-label").value.trim();
    const secondKey = $("add-second-key").value.trim();

    let first = null;
    const fail = (field, message) => { setFieldError(field, message); first ??= field; };
    if (!label) fail($("field-add-label"), "Give this contact a name.");
    else if (s.contacts.some((c) => c.label.toLowerCase() === label.toLowerCase())) fail($("field-add-label"), "Another contact already has this name.");
    if (!publicKey) fail($("field-add-key"), "Paste the contact's public key.");
    else {
      await checkKey(); // make sure the latest text was checked
      if (!checked.valid) first ??= $("field-add-key");
    }
    if (firstSetup) {
      if (!secondLabel) fail($("field-add-second-label"), "Give this contact a name.");
      else if (secondLabel.toLowerCase() === label.toLowerCase()) fail($("field-add-second-label"), "Two contacts have the same name.");
      if (!secondKey) fail($("field-add-second-key"), "Paste the contact's public key.");
      else {
        await checkSecondKey();
        if (!second.valid) first ??= $("field-add-second-key");
      }
    }
    if (!$("add-confirmed").checked) fail($("field-add-confirmed"), "Confirm the fingerprint with the contact first.");
    if (first) { first.querySelector("input, textarea, select")?.focus(); return; }

    $("add-submit").disabled = true;
    try {
      const threshold = Number($("add-threshold").value);
      const result = firstSetup
        ? await client.call("configureRecovery", { session: s.session, threshold, contacts: [{ label, publicKey }, { label: secondLabel, publicKey: secondKey }] })
        : await client.call("addContact", { session: s.session, label, publicKey, threshold });
      s.policy = result.policy;
      s.contacts = result.contacts;
      const saved = await persist(result.vault);
      added = { id: s.id, bytes: result.vault };
      $("added-policy").textContent = `${result.policy.threshold} of ${result.policy.total} recovery contacts`;
      $("added-summary").textContent =
        (firstSetup ? "Recovery contacts are configured. " : `${result.added.label} is now contact ${result.added.index}. `) +
        `The vault uses share set ${result.policy.shareSet}, and any ` +
        `${result.policy.threshold} of ${result.policy.total} contacts can recover it.`;
      $("contact-drawer").close();
      if (saved) notify.success("Contact added", { message: "Send the updated vault file to your contacts." });
      else notify.warning("The contact was added but not saved in this browser", { message: pendingSave().reason });
    } catch (err) {
      $("add-error").textContent = describeError(err);
      $("add-error").hidden = false;
      $("add-submit").disabled = false;
    } finally {
      render();
      $("vault-policy").textContent = s.policy.total ? `${s.policy.threshold} of ${s.policy.total} recovery contacts` : "No recovery contacts";
      $("vault-shareset").textContent = String(s.policy.shareSet);
    }
  });

  $("added-download").addEventListener("click", async () => {
    if (!added) return;
    try {
      if (await backupBytes({ client, store, name: currentSession()?.name ?? "vault", bytes: added.bytes })) onBackedUp();
    } catch (err) {
      notify.error("Could not download the vault file", { message: describeError(err) });
    }
  });
  $("added-dismiss").addEventListener("click", clear);

  return { render, clear };
}
