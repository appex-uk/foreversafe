// The unlocked vault: items, the recovery circle and the unsaved-change banner. Recovery arrives in a later step.

import { $, download, el, fileSafe } from "/dom.js";
import { currentSession, lockCurrent, pendingSave } from "/session.js";
import { initItemsView } from "/items-view.js";
import { initContactsView } from "/contacts-view.js";
import { initPersistence } from "/persist.js";
import { initBackupPrompt } from "/backup.js";
import { confirm } from "/wds/wds.js";
import { notify } from "/notify.js";
import { PerItemSyncFlusher, serializeUnsynced } from "/sync.js";

export function initVaultView({ client, store, navigate }) {
  const backup = initBackupPrompt({ store });
  const saving = client ? initPersistence({ client, store, onSaved: () => backup.refresh() }) : null;
  const items = client ? initItemsView({ client, persist: saving.persist }) : null;
  const contacts = client ? initContactsView({ client, store, persist: saving.persist, onBackedUp: () => backup.refresh() }) : null;
  async function show() {
    syncNav();
    const s = currentSession();
    if (!s) { navigate("vaults"); return; }
    $("show-audit").hidden = Boolean(s.scoped) || !client;
    $("recovery-circle").hidden = Boolean(s.scoped);
    $("vault-name").textContent = s.name;
    $("vault-policy").textContent = !s.policy ? "Not available" : s.policy.total ? `${s.policy.threshold} of ${s.policy.total} recovery contacts` : "No recovery contacts";
    $("vault-shareset").textContent = s.policy ? String(s.policy.shareSet) : "Not available";
    $("vault-id").textContent = s.id.slice(0, 16);
    const meta = store ? (await store.list()).find((v) => v.id === s.id) : null;
    $("vault-events").textContent = s.scoped ? "Not available" : meta ? `${meta.headSeq + 1} signed events` : "";
    if (store) {
      const unsynced = await store.countPending(s?.id);
      $("unsynced-badge").hidden = unsynced === 0;
      $("unsynced-badge").textContent = `${unsynced} unsynced`;
    }
    items?.render();
    saving?.showPending();
    contacts?.render();
    backup.refresh();
  }

  async function lock({ quiet = false } = {}) {
    contacts?.clear();
    backup.forget();
    $("audit-modal").close();
    $("audit-rows").replaceChildren();
    if (await lockCurrent(client) && !quiet) notify.success("Vault locked");
    syncNav();
    navigate("vaults");
  }

  $("show-audit").addEventListener("click", async () => {
    const s = currentSession();
    if (!s || s.scoped || !client) return;
    $("show-audit").disabled = true;
    try {
      const { events } = await client.call("listAuditHistory", { session: s.session });
      if (!Array.isArray(events)) throw new Error("The vault does not contain a readable root history.");
      if (currentSession() !== s) return;
      const labels = {
        vault_created: "Vault created", content_updated: "Content updated",
        recovery_reconfigured: "Recovery reconfigured", owner_replaced: "Owner replaced",
        risk_acknowledged: "Owner risk acknowledged", compartment_created: "Compartment created",
        compartment_renamed: "Compartment renamed", compartment_deleted: "Compartment deleted",
        item_moved: "Item moved", format_migrated: "Format migrated",
        private_checkpoint: "Private checkpoint",
        item_created: "Item created", item_updated: "Item updated", item_removed: "Item removed",
        item_renamed: "Item renamed",
      };
      $("audit-rows").replaceChildren(...events.toReversed().map((event) => {
        const date = new Date(event.time * 1000);
        const time = Number.isFinite(date.getTime()) ? date.toLocaleString() : "Invalid recorded time";
        const detail = event.detail;
        let description = "Details not recorded";
        if (detail) {
          if (detail.action === "item_moved") description = `${detail.itemName} (${detail.kind}): ${detail.compartmentName} → ${detail.destinationName}`;
          else if (detail.action === "item_renamed") description = `${detail.previousName} → ${detail.itemName} (${detail.kind}), ${detail.compartmentName}`;
          else if (detail.action === "compartment_renamed") description = `${detail.previousName} → ${detail.compartmentName}`;
          else if (detail.itemName) description = `${detail.itemName} (${detail.kind}), ${detail.compartmentName}`;
          else description = detail.compartmentName;
        }
        return el("tr", {},
          el("td", { textContent: String(event.seq) }),
          el("td", { textContent: time }),
          el("td", { textContent: labels[detail?.action ?? event.type] ?? event.type }),
          el("td", { textContent: description }));
      }));
      $("audit-modal").setAttribute("heading", "Signed vault history");
      $("audit-modal").open();
    } catch (err) {
      if (currentSession() === s) notify.error("Could not load audit history", { message: err.message });
    } finally {
      $("show-audit").disabled = false;
    }
  });
  $("audit-modal").addEventListener("wds-close", () => {
    $("audit-modal").removeAttribute("heading");
    $("audit-rows").replaceChildren();
  });

  /** The sidebar link to the open vault exists only while one is unlocked. */
  function syncNav() {
    const s = currentSession();
    $("nav-vault").hidden = !s;
    $("nav-vault-name").textContent = s ? s.name : "Open vault";
  }

  $("lock").addEventListener("click", async () => {
    if (pendingSave() && !(await confirm({
      title: "Lock without saving the last change?",
      message: "The last change is not saved in this browser. Download the vault file first if you want to keep it.",
      confirmLabel: "Lock anyway", danger: true,
    }))) return;
    const s = currentSession();
    const unsynced = store ? await store.countPending(s?.id) : 0;
    if (unsynced > 0) {
      $("unsynced-lock-message").textContent =
        `${unsynced} unsynced change${unsynced === 1 ? "" : "s"} have not been sent to the hosted service. Choose what to do before locking.`;
      $("unsynced-lock-modal").setAttribute("heading", "Unsynced changes");
      $("unsynced-lock-modal").open();
      return;
    }
    lock();
  });
  $("unsynced-lock-keep").addEventListener("click", () => {
    $("unsynced-lock-modal").close();
    lock();
  });
  $("unsynced-lock-export").addEventListener("click", async () => {
    const s = currentSession();
    if (!s || !store) return;
    try {
      const bytes = await serializeUnsynced(store, s.id);
      if (!bytes.length) {
        notify.info("No unsynced changes remain");
        $("unsynced-lock-modal").close();
        await lock();
        return;
      }
      if (await download(`${fileSafe(s.name)}.unsynced.json`, bytes)) {
        notify.success("Unsynced changes exported");
        $("unsynced-lock-modal").close();
        await lock();
      }
    } catch (err) {
      notify.error("Could not export unsynced changes", { message: err.message });
    }
  });
  $("unsynced-lock-sync").addEventListener("click", async () => {
    if (!store) return;
    const s = currentSession();
    $("unsynced-lock-sync").disabled = true;
    try {
      const flusher = new PerItemSyncFlusher({ store, client });
      await flusher.resumePrepared({ session: s?.session });
      const remaining = await store.countPending(s?.id);
      if (remaining === 0) {
        notify.success("Unsynced changes synchronized");
        $("unsynced-lock-modal").close();
        await lock();
      } else {
        $("unsynced-lock-message").textContent =
          `${remaining} unsynced change${remaining === 1 ? "" : "s"} remain. They stay sealed on this device; retry, export, or keep them.`;
        notify.warning("Synchronization is incomplete");
      }
    } catch (err) {
      notify.error("Could not synchronize unsynced changes", { message: err.message });
    } finally {
      $("unsynced-lock-sync").disabled = false;
    }
  });
  $("unsynced-lock-modal").addEventListener("wds-close", () => {
    $("unsynced-lock-modal").removeAttribute("heading");
  });
  return { show, lock, syncNav, persist: saving?.persist };
}
