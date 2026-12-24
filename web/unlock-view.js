// The "Unlock" screen: a stored or chosen owner key file plus the passphrase.

import { $, readFile, setFieldError } from "/dom.js";
import { describeError } from "/messages.js";
import { setSession } from "/session.js";
import { notify } from "/notify.js";

export function initUnlockView({ client, store, navigate, persist }) {
  let target = null; // { id, name, hasKeyFile }

  /** Prepares the form for a vault and shows it. */
  async function open(id) {
    const rec = store ? await store.get(id) : null;
    if (!rec) { navigate("vaults"); return; }
    target = { id, name: rec.name, hasKeyFile: rec.hasKeyFile };
    reset();
    $("unlock-name").textContent = `“${rec.name}”`;
    updateKeySource();
    if (!client) {
      $("unlock-error").textContent = "The cryptography module is not running, so this vault cannot be opened. See the Status page.";
      $("unlock-error").hidden = false;
    }
    navigate("unlock");
  }

  function reset() {
    $("unlock-form").reset();
    for (const f of ["field-keyfile", "field-unlock-passphrase"]) setFieldError($(f), null);
    $("unlock-error").hidden = true;
    $("unlock-status").textContent = "";
    $("unlock-submit").disabled = !client;
    $("unlock-credential-type").value = "owner";
    $("unlock-scoped-fields").hidden = true;
  }

  /** Called when the screen is shown without a vault chosen (a reload or a typed URL). */
  function ensureTarget() {
    if (!target) navigate("vaults");
  }

  function updateKeySource() {
    const scoped = $("unlock-credential-type").value === "compartment";
    const storedAvailable = target?.hasKeyFile && !scoped;
    $("unlock-stored").hidden = !storedAvailable;
    $("field-keyfile").hidden = storedAvailable && $("unlock-key-source").value === "stored";
    $("unlock-keyfile-label").textContent = scoped ? "Private compartment key file" : "Owner key file";
    setFieldError($("field-keyfile"), null);
    $("unlock-error").hidden = true;
  }

  $("unlock-keyfile").addEventListener("change", () => setFieldError($("field-keyfile"), null));
  $("unlock-key-source").addEventListener("change", updateKeySource);
  $("unlock-passphrase").addEventListener("input", () => setFieldError($("field-unlock-passphrase"), null));
  $("unlock-credential-type").addEventListener("change", () => {
    const scoped = $("unlock-credential-type").value === "compartment";
    $("unlock-scoped-fields").hidden = !scoped;
    updateKeySource();
  });

  $("unlock-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!target || !client) return;
    $("unlock-error").hidden = true;
    const file = $("unlock-keyfile").files[0];
    let passphrase = $("unlock-passphrase").value;
    $("unlock-passphrase").value = ""; // never kept on the page after submission

    if (!passphrase) { setFieldError($("field-unlock-passphrase"), "Enter your passphrase."); return; }
    $("unlock-submit").disabled = true;
    $("unlock-status").textContent = "Unlocking. Deriving the key takes a moment…";
    try {
      const rec = await store.get(target.id);
      if (!rec) throw new Error("This vault is no longer stored in this browser.");
      const useStored = !$("unlock-stored").hidden && $("unlock-key-source").value === "stored";
      const keyFile = useStored ? await store.getKeyFile(target.id) : file ? await readFile(file) : null;
      if (!keyFile) {
        if (useStored) throw new Error("The stored owner key file is no longer available. Choose another key file.");
        setFieldError($("field-keyfile"), $("unlock-credential-type").value === "compartment"
          ? "Choose your private compartment key file."
          : "Choose your owner key file.");
        return;
      }
      let opened;
      if ($("unlock-credential-type").value === "compartment") {
        const compartmentId = $("unlock-compartment-id").value.trim();
        const slotIndex = Number($("unlock-slot").value);
        const bundleText = $("unlock-access-bundle").value.trim();
        const ownerCheckCode = $("unlock-owner-check-code").value.trim().toLowerCase();
        const options = {
          vault: rec.bytes, keyFile, passphrase, compartmentId, slotIndex,
        };
        if (bundleText) {
          if (!/^[0-9a-f]{12}$/i.test(ownerCheckCode)) throw new Error("Enter the 12-character owner check code.");
          options.bundle = new TextEncoder().encode(bundleText);
          options.ownerCheckCode = ownerCheckCode;
        } else if (!compartmentId || !Number.isInteger(slotIndex) || slotIndex < 1) {
          throw new Error("Enter the compartment ID and key slot, or paste an access bundle.");
        }
        const scoped = await client.call("unlockScoped", options);
        opened = {
          scoped: true, session: scoped.session,
          name: scoped.compartment.name, compartment: scoped.compartment,
          items: (scoped.items ?? []).map((it) => ({ ...it, compartmentId: compartmentId })),
          compartments: [{ ...scoped.compartment, private: true }],
          policy: null, contacts: [],
        };
        passphrase = null;
        setSession({ id: target.id, name: target.name, session: opened.session, scoped: true,
          policy: null, contacts: [], items: opened.items,
          compartments: opened.compartments });
        $("unlock-form").reset();
        navigate("vault");
        return;
      }
      opened = await client.call("unlock", { vault: rec.bytes, keyFile, passphrase });
      passphrase = null;
      setSession({ id: target.id, name: target.name, session: opened.session, policy: opened.policy, contacts: opened.contacts, items: opened.items, compartments: opened.compartments });
      if (opened.migrated) {
        const saved = await persist(opened.vault);
        if (saved) notify.success("Compartments are now available", { message: "Your items are in personal." });
        else notify.warning("The compartment upgrade is not saved", { message: "Retry or download the vault before locking." });
      }
      $("unlock-form").reset();
      navigate("vault");
    } catch (err) {
      $("unlock-error").textContent = describeError(err);
      $("unlock-error").hidden = false;
      $("unlock-passphrase").focus();
    } finally {
      $("unlock-submit").disabled = false;
      $("unlock-status").textContent = "";
    }
  });

  return { open, ensureTarget };
}
