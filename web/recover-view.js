// "Recover a vault": the recoverer's side. Step 1 makes a recovery request and a one-time key;
// step 2 turns the contacts' share files into a recovered vault with new owner keys. Everything is
// read from files the person chooses; nothing is written to browser storage until a recovery succeeds.

import { $, download, fileSafe, groupHex, readFile, setFieldError } from "/dom.js";
import { ApiError } from "/api.js";
import { describeError } from "/messages.js";
import { setPendingSave, setSession } from "/session.js";
import { KEY_FILE_WARNING, saveVault } from "/vaults.js";
import { confirm } from "/wds/wds.js";
import { notify } from "/notify.js";
import { backupBytes } from "/backup.js";

const MIN_PASSPHRASE = 12;

export function initRecoverView({ client, store, navigate }) {
  const unavailable = !client;
  $("recover-unavailable").hidden = !unavailable;
  $("recover-steps").hidden = unavailable;
  if (unavailable) return { enter() {} };

  let request = null; // { request, keyFile, fingerprint }: step 1's output, in memory only
  let result = null; // the recovered vault awaiting the new owner key file to be saved

  /** Reads a required file input, showing an error under it when none is chosen. */
  const file = async (inputId, fieldId, message) => {
    const f = $(inputId).files[0];
    if (!f) { setFieldError($(fieldId), message); return null; }
    return readFile(f);
  };
  for (const [input, field] of [["req-vault", "field-req-vault"], ["req-passphrase", "field-req-passphrase"],
    ["rec-vault", "field-rec-vault"], ["rec-request", "field-rec-request"], ["rec-key", "field-rec-key"],
    ["rec-keypass", "field-rec-keypass"], ["rec-shares", "field-rec-shares"], ["rec-name", "field-rec-name"],
    ["rec-pass", "field-rec-pass"], ["rec-confirm", "field-rec-confirm"]]) {
    $(input).addEventListener("input", () => setFieldError($(field), null));
    $(input).addEventListener("change", () => setFieldError($(field), null));
  }
  $("rec-shares").addEventListener("change", () => {
    const n = $("rec-shares").files.length;
    $("rec-shares-hint").textContent = n ? `${n} share file${n === 1 ? "" : "s"} chosen.` : "Choose all of the share files you received at once.";
  });

  // ---- step 1: the request ----
  $("request-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("request-error").hidden = true;
    const vault = await file("req-vault", "field-req-vault", "Choose your vault file.");
    const pass = $("req-passphrase").value;
    if (pass.length < MIN_PASSPHRASE) setFieldError($("field-req-passphrase"), `Use at least ${MIN_PASSPHRASE} characters.`);
    if (!vault || pass.length < MIN_PASSPHRASE) return;

    $("req-passphrase").value = "";
    $("request-submit").disabled = true;
    $("request-status").textContent = "Creating the one-time key. This takes a moment…";
    try {
      const made = await client.call("recoveryRequest", { vault, passphrase: pass });
      request?.keyFile.fill(0);
      request = { request: made.request, keyFile: made.keyFile, fingerprint: made.fingerprint };
      $("request-policy").textContent = `any ${made.policy.threshold} of ${made.policy.total} contacts`;
      $("request-fingerprint").textContent = groupHex(made.fingerprint);
      $("request-result").hidden = false;
      $("req-vault").value = "";
    } catch (err) {
      $("request-error").textContent = describeError(err);
      $("request-error").hidden = false;
    } finally {
      $("request-submit").disabled = false;
      $("request-status").textContent = "";
    }
  });
  async function saveRecoveryFile(name, bytes) {
    try { await download(name, bytes); }
    catch (err) { notify.error("Could not save the recovery file", { message: describeError(err) }); }
  }
  $("request-key-download").addEventListener("click", () => { if (request) saveRecoveryFile("recovery-onetime.key", request.keyFile); });
  $("request-download").addEventListener("click", () => { if (request) saveRecoveryFile("recovery.request", request.request); });

  // ---- step 2: recover ----
  $("recover-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("recover-error").hidden = true;
    const vault = await file("rec-vault", "field-rec-vault", "Choose your vault file.");
    const req = await file("rec-request", "field-rec-request", "Choose your request file.");
    const keyFile = await file("rec-key", "field-rec-key", "Choose the one-time key file.");
    const keyPass = $("rec-keypass").value;
    if (!keyPass) setFieldError($("field-rec-keypass"), "Enter the passphrase for the one-time key.");
    const shareFiles = [...$("rec-shares").files];
    if (!shareFiles.length) setFieldError($("field-rec-shares"), "Choose the share files from your contacts.");
    const name = $("rec-name").value.trim();
    if (!name) setFieldError($("field-rec-name"), "Give the vault a name.");
    const pass = $("rec-pass").value;
    if (pass.length < MIN_PASSPHRASE) setFieldError($("field-rec-pass"), `Use at least ${MIN_PASSPHRASE} characters.`);
    if ($("rec-confirm").value !== pass) setFieldError($("field-rec-confirm"), "The passphrases do not match.");
    if (!vault || !req || !keyFile || !keyPass || !shareFiles.length || !name || pass.length < MIN_PASSPHRASE || $("rec-confirm").value !== pass) return;
    const shares = await Promise.all(shareFiles.map(readFile));

    for (const id of ["rec-keypass", "rec-pass", "rec-confirm"]) $(id).value = "";
    $("recover-submit").disabled = true;
    $("recover-status").textContent = "Recovering. Combining the shares and deriving keys takes a moment…";
    try {
      const done = await client.call("recover", { vault, request: req, keyFile, keyPassphrase: keyPass, shares, newPassphrase: pass });
      result = await keep(done, name);
      for (const id of ["rec-vault", "rec-request", "rec-key", "rec-shares"]) $(id).value = "";
      showResult();
    } catch (err) {
      $("recover-error").textContent = describeFailure(err);
      $("recover-error").hidden = false;
    } finally {
      $("recover-submit").disabled = false;
      $("recover-status").textContent = "";
    }
  });

  /** A recovery failure in plain words, with how many share files fitted the request. */
  function describeFailure(err) {
    const text = describeError(err);
    const { returned, usable } = err instanceof ApiError ? err.extra ?? {} : {};
    if (typeof returned !== "number") return text;
    return `${text} ${returned} share file${returned === 1 ? " was" : "s were"} given and ${usable} matched this request. Nothing was saved.`;
  }

  /** Stores the recovered vault (a failure to store is reported, not fatal) and opens its session. */
  async function keep(done, name) {
    let id;
    let note = "";
    let stored = false;
    try {
      if (!store) throw new Error("this browser cannot store vaults");
      const saved = await saveVault({ client, store, bytes: done.vault, name });
      id = saved.id;
      stored = true;
      // A key file kept for an earlier owner of this vault no longer opens it.
      await store.deleteKeyFile(id);
    } catch (err) {
      note = `The recovered vault was not saved in this browser: ${describeError(err)} Download it before you leave.`;
      id ??= (await client.call("verifyVault", { vault: done.vault })).vaultId;
      setPendingSave({ bytes: done.vault, reason: describeError(err) });
    }
    setSession({ id, name, session: done.session, policy: done.policy, contacts: done.contacts, items: done.items, compartments: done.compartments });
    if (done.migrated && stored) notify.success("Compartments are now available", { message: "Your items are in personal." });
    return { id, name, vault: done.vault, ownerKeyFile: done.ownerKeyFile, policy: done.policy, contacts: done.contacts,
      returned: done.returned, usable: done.usable, items: done.items.length, stored, note, downloaded: false };
  }

  function showResult() {
    const r = result;
    $("recover-steps").hidden = true;
    $("recover-result").hidden = false;
    $("recover-policy").textContent = `${r.policy.threshold} of ${r.policy.total} recovery contacts`;
    $("recover-summary").textContent =
      `${r.items} item${r.items === 1 ? "" : "s"} recovered from ${r.usable} usable share${r.usable === 1 ? "" : "s"}. ` +
      `The vault has a new owner key.`;
    $("recover-store-note").textContent = r.note;
    $("recover-store-note").hidden = !r.note;
    $("recover-remember").disabled = !r.stored;
    $("recover-remember").checked = false;
    $("recover-key-saved").checked = false;
    updateContinue();
  }

  const updateContinue = () => {
    $("recover-continue").disabled = !(result && (result.downloaded || $("recover-key-saved").checked));
  };
  $("recover-key-saved").addEventListener("change", updateContinue);
  $("recover-key-download").addEventListener("click", async () => {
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
  $("recover-vault-download").addEventListener("click", async () => {
    if (!result) return;
    try {
      await backupBytes({ client, store, name: result.name, bytes: result.vault });
    } catch (err) {
      notify.error("Could not download the vault file", { message: describeError(err) });
    }
  });
  $("recover-continue").addEventListener("click", async () => {
    const r = result;
    if (!r) return;
    if ($("recover-remember").checked && r.stored) {
      try {
        if (await confirm(KEY_FILE_WARNING)) await store.putKeyFile(r.id, r.ownerKeyFile);
      } catch (err) {
        notify.error("Could not store the key file", { message: describeError(err) });
      }
    }
    r.ownerKeyFile.fill(0);
    result = null;
    $("recover-result").hidden = true;
    $("recover-steps").hidden = false;
    notify.success("Vault recovered and unlocked");
    navigate("vault");
  });

  // Coming back to the screen shows a recovery that is waiting for its key file to be saved.
  return { enter() { if (result) showResult(); } };
}
