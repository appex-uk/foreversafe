// Saving the vault after a change. The worker has already applied the change; this stores
// the bytes it returned. If storing fails the change stays applied in memory and the page
// says so, with a way to retry or to download the vault.

import { $, download, fileSafe } from "/dom.js";
import { describeError } from "/messages.js";
import { currentSession, pendingSave, setPendingSave } from "/session.js";
import { notify } from "/notify.js";
import { saveVault } from "/vaults.js";

export function initPersistence({ client, store, onSaved = () => {} }) {
  /**
   * Stores the vault the worker just produced, after verifying it and checking its history.
   * Resolves with whether it was saved.
   */
  async function persist(bytes) {
    try {
      await saveVault({ client, store, bytes });
      setPendingSave(null);
      onSaved();
      return true;
    } catch (err) {
      setPendingSave({ bytes, reason: describeError(err) });
      return false;
    } finally {
      showPending();
    }
  }

  function showPending() {
    const p = pendingSave();
    $("unsaved").hidden = !p;
    $("unsaved-reason").textContent = p?.reason ?? "";
  }

  $("unsaved-download").addEventListener("click", async () => {
    const p = pendingSave();
    if (!p) return;
    try { await download(`${fileSafe(currentSession()?.name ?? "vault")}.fsv`, p.bytes); }
    catch (err) { notify.error("Could not save the vault file", { message: describeError(err) }); }
  });
  $("unsaved-retry").addEventListener("click", async () => {
    const p = pendingSave();
    if (!p) return;
    try {
      await saveVault({ client, store, bytes: p.bytes });
      setPendingSave(null);
      onSaved();
      notify.success("Saved");
    } catch (err) {
      setPendingSave({ bytes: p.bytes, reason: describeError(err) });
    }
    showPending();
  });

  return { persist, showPending };
}
