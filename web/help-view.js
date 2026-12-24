// "Help someone recover": the contact's side. The share is unwrapped from the vault file with the
// contact's key, shown with everything needed to judge the request, and released only after the
// contact types the fingerprint the requester read to them over a channel they trust.

import { $, download, groupHex, readFile, setFieldError } from "/dom.js";
import { describeError } from "/messages.js";
import { notify } from "/notify.js";

/** What a person typed, ignoring case and the spaces, colons and dashes people add when reading hex. */
const normalise = (text) => text.toLowerCase().replace(/[\s:-]/g, "");

export function initHelpView({ client }) {
  const unavailable = !client;
  $("help-unavailable").hidden = !unavailable;
  $("help-form").hidden = unavailable;
  if (unavailable) return { leave() {} };

  let offer = null; // { handle, fingerprint }: an unwrapped share not yet released
  let share = null; // the released share file

  for (const [input, field] of [["help-vault", "field-help-vault"], ["help-request", "field-help-request"],
    ["help-key", "field-help-key"], ["help-passphrase", "field-help-passphrase"], ["offer-typed", "field-offer-typed"]]) {
    $(input).addEventListener("input", () => setFieldError($(field), null));
    $(input).addEventListener("change", () => setFieldError($(field), null));
  }

  async function closeOffer() {
    const o = offer;
    offer = null;
    $("help-offer").hidden = true;
    $("offer-typed").value = "";
    if (o) await client.call("closeShare", { offer: o.handle }).catch(() => {});
  }

  function reset() {
    share?.fill(0);
    share = null;
    $("help-released").hidden = true;
    $("help-form").hidden = false;
    $("help-form").reset();
    $("help-error").hidden = true;
    $("offer-error").hidden = true;
  }

  $("help-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("help-error").hidden = true;
    const read = async (input, field, message) => {
      const f = $(input).files[0];
      if (!f) { setFieldError($(field), message); return null; }
      return readFile(f);
    };
    const vault = await read("help-vault", "field-help-vault", "Choose the vault file.");
    const request = await read("help-request", "field-help-request", "Choose the recovery request file.");
    const keyFile = await read("help-key", "field-help-key", "Choose your key file.");
    const passphrase = $("help-passphrase").value;
    if (!passphrase) setFieldError($("field-help-passphrase"), "Enter your passphrase.");
    if (!vault || !request || !keyFile || !passphrase) return;

    $("help-passphrase").value = "";
    $("help-submit").disabled = true;
    $("help-status").textContent = "Opening your share. Deriving the key takes a moment…";
    try {
      await closeOffer();
      const opened = await client.call("openShare", { vault, keyFile, passphrase, request });
      const d = opened.details;
      offer = { handle: opened.offer, fingerprint: d.requestFingerprint };
      $("offer-vault").textContent = d.vaultId;
      $("offer-slot").textContent = `Contact ${d.index} of ${d.policy.total}`;
      $("offer-policy").textContent = `any ${d.policy.threshold} of ${d.policy.total} contacts`;
      $("offer-shareset").textContent = String(d.policy.shareSet);
      $("offer-fingerprint").textContent = groupHex(d.requestFingerprint);
      $("offer-error").hidden = true;
      $("help-offer").hidden = false;
      $("offer-typed").focus();
    } catch (err) {
      $("help-error").textContent = describeError(err);
      $("help-error").hidden = false;
    } finally {
      $("help-submit").disabled = false;
      $("help-status").textContent = "";
    }
  });

  $("offer-release").addEventListener("click", async () => {
    if (!offer) return;
    if (normalise($("offer-typed").value) !== offer.fingerprint) {
      setFieldError($("field-offer-typed"), "That is not the fingerprint of this request. Ask the person to read it again, and check which request file you chose.");
      return;
    }
    try {
      const released = await client.call("releaseShare", { offer: offer.handle });
      share = released.share;
      await closeOffer();
      $("help-form").hidden = true;
      $("help-released").hidden = false;
      notify.success("Share released");
    } catch (err) {
      $("offer-error").textContent = describeError(err);
      $("offer-error").hidden = false;
    }
  });

  $("offer-cancel").addEventListener("click", closeOffer);
  $("help-another").addEventListener("click", reset);
  $("share-download").addEventListener("click", async () => {
    if (!share) return;
    try { await download("recovery.share", share); }
    catch (err) { notify.error("Could not save the share file", { message: describeError(err) }); }
  });

  // The unwrapped share does not outlive the visit.
  return { leave() { closeOffer(); if (share) reset(); } };
}
