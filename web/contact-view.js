// The "I am a contact" page: generates a contact's ML-KEM key in the browser, offers the
// passphrase-protected key file for download and shows the public key to send to the owner
// together with its fingerprint. No vault is needed and nothing is stored in this browser.

import { $, download, groupHex, setFieldError } from "/dom.js";
import { describeError } from "/messages.js";
import { notify } from "/notify.js";

const MIN_PASSPHRASE = 12;

export function initContactView({ client }) {
  let result = null; // { keyFile, publicKey, fingerprint }

  const unavailable = !client;
  $("contact-unavailable").hidden = !unavailable;
  $("contact-form").hidden = unavailable;
  if (unavailable) return { enter() {}, leave() {} };

  for (const id of ["contact-passphrase", "contact-confirm"]) {
    $(id).addEventListener("input", () => setFieldError($(id).closest(".wds-field"), null));
  }

  function wipe() {
    if (result) result.keyFile.fill(0);
    result = null;
    $("contact-public").value = "";
    $("contact-fingerprint").textContent = "";
  }

  function reset() {
    wipe();
    $("contact-form").hidden = false;
    $("contact-result").hidden = true;
    $("contact-form").reset();
    setFieldError($("field-contact-passphrase"), null);
    setFieldError($("field-contact-confirm"), null);
    $("contact-error").hidden = true;
    $("contact-status").textContent = "";
    $("contact-submit").disabled = false;
  }

  $("contact-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("contact-error").hidden = true;
    const pass = $("contact-passphrase").value;
    let first = null;
    if (pass.length < MIN_PASSPHRASE) { setFieldError($("field-contact-passphrase"), `Use at least ${MIN_PASSPHRASE} characters.`); first = "contact-passphrase"; }
    if ($("contact-confirm").value !== pass) { setFieldError($("field-contact-confirm"), "The passphrases do not match."); first ??= "contact-confirm"; }
    if (first) { $(first).focus(); return; }

    $("contact-passphrase").value = "";
    $("contact-confirm").value = "";
    $("contact-submit").disabled = true;
    $("contact-status").textContent = "Generating your key. Protecting it takes about a second…";
    try {
      const made = await client.call("generateContactKey", { passphrase: pass });
      result = { keyFile: made.keyFile, publicKey: made.publicKey, fingerprint: made.fingerprint };
      $("contact-public").value = made.publicKey;
      $("contact-fingerprint").textContent = groupHex(made.fingerprint);
      $("contact-form").hidden = true;
      $("contact-result").hidden = false;
    } catch (err) {
      $("contact-error").textContent = describeError(err);
      $("contact-error").hidden = false;
      $("contact-submit").disabled = false;
      $("contact-status").textContent = "";
    }
  });

  $("contact-download").addEventListener("click", async () => {
    if (!result) return;
    try { await download("recovery-contact.key", result.keyFile); }
    catch (err) { notify.error("Could not save the contact key file", { message: describeError(err) }); }
  });
  $("contact-copy").addEventListener("click", async () => {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(result.publicKey);
      notify.success("Public key copied");
    } catch {
      notify.error("Could not copy to the clipboard", { message: "Select the public key and copy it by hand." });
    }
  });
  $("contact-another").addEventListener("click", reset);

  reset();
  // Leaving the page discards the key file held in memory, so it must be downloaded first.
  return { enter() {}, leave: () => { if (result) reset(); } };
}
