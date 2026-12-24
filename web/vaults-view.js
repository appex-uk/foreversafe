// The "Vaults" screen: the vaults kept in this browser and the state of browser storage.

import { requestPersistence, saveVault, storageStatus } from "/vaults.js";
import { $, download, el, fileSafe, formatBytes, readFile } from "/dom.js";
import { backupSummary, exportStored } from "/backup.js";
import { describeError } from "/messages.js";
import { currentSession } from "/session.js";
import { confirm } from "/wds/wds.js";
import { notify } from "/notify.js";

/** Wires the screen to a store. Returns { refresh }. */
export { formatBytes };

export function initVaultsView({ store, onOpen }) {
  let client = null; // importing needs the cryptography module, which may start after this screen
  const render = async () => {
    const vaults = store ? await store.list() : [];
    const rows = $("vault-rows");
    rows.replaceChildren();
    $("vault-empty").hidden = vaults.length > 0;
    $("vault-table").hidden = vaults.length === 0;

    for (const v of vaults) {
      const item = (label, value, danger = false) => {
        const node = el("wds-menu-item", { textContent: label });
        node.setAttribute("value", value);
        if (danger) node.setAttribute("danger", "");
        return node;
      };
      const actions = el("wds-menu-button", { label: `Actions for ${v.name}` });
      actions.append(item("Export vault file", "export"));
      if (v.hasKeyFile) {
        actions.append(item("Download key file", "download-key"), item("Forget stored key file", "forget-key"), el("wds-menu-separator"));
      }
      actions.append(...(v.hasKeyFile ? [] : [el("wds-menu-separator")]), item("Delete from this browser…", "delete", true));
      actions.addEventListener("wds-select", (e) => act(v, e.detail.value));

      const keyBadge = el("span", { className: `wds-badge ${v.hasKeyFile ? "wds-badge--warning" : "wds-badge--neutral"}`,
        textContent: v.hasKeyFile ? "Stored on this device" : "Not stored" });
      const open = el("button", { type: "button", className: "wds-btn wds-btn--secondary wds-btn--sm", textContent: "Open" });
      open.addEventListener("click", () => onOpen(v.id));
      const unlocked = currentSession()?.id === v.id;
      const row = el("tr", {},
        el("td", {}, v.name, ...(unlocked ? [" ", el("span", { className: "wds-badge wds-badge--success", textContent: "Unlocked" })] : [])),
        el("td", { className: "wds-text-sm wds-text-muted", textContent: v.id.slice(0, 8) }),
        el("td", { textContent: formatBytes(v.size) }),
        el("td", { textContent: new Date(v.updated).toLocaleString() }),
        el("td", { textContent: `event ${v.headSeq}` }),
        el("td", {}, backupBadge(v)),
        el("td", {}, keyBadge),
        el("td", { className: "wds-table-actions-col" }, open, actions),
      );
      row.dataset.vaultId = v.id;
      rows.append(row);
    }
  };

  function backupBadge(v) {
    const text = backupSummary(v);
    return el("span", { className: `wds-badge ${text ? "wds-badge--warning" : "wds-badge--success"}`, textContent: text || "Backed up" });
  }

  async function act(v, action) {
    if (action === "export") {
      try {
        if (await exportStored({ store, id: v.id })) {
          notify.success("Vault file downloaded");
          await render();
        }
      } catch (err) {
        notify.error("Could not export the vault", { message: describeError(err) });
      }
    } else if (action === "download-key") {
      try {
        const bytes = await store.getKeyFile(v.id);
        if (!bytes) throw new Error("The stored owner key file is no longer available.");
        await download(`${fileSafe(v.name)}.owner.key`, bytes);
      } catch (err) {
        notify.error("Could not save the owner key file", { message: describeError(err) });
      }
    } else if (action === "forget-key") {
      const ok = await confirm({
        title: `Forget the stored key file for “${v.name}”?`,
        message: "Only this browser's copy is removed. Keep a copy of the key file elsewhere and keep its passphrase safe. Without them, the vault is permanently inaccessible unless recovery contacts were configured.",
        confirmLabel: "Forget key file", danger: true,
      });
      if (ok) { await store.deleteKeyFile(v.id); notify.success("Key file forgotten"); await render(); }
    } else if (action === "delete") {
      const ok = await confirm({
        title: `Delete “${v.name}” from this browser?`,
        message: "This removes the vault and any stored key file from this browser only. If you have no other copy and cannot recover it through your recovery contacts, it is gone for good.",
        confirmLabel: "Delete", danger: true,
      });
      if (ok) { await store.delete(v.id); notify.success("Vault deleted from this browser"); await render(); await renderStorage(); }
    }
  }

  const renderStorage = async () => {
    const s = await storageStatus();
    const badge = $("storage-state");
    if (!store) {
      badge.className = "wds-badge wds-badge--danger";
      badge.textContent = "Unavailable";
      $("storage-detail").textContent = "This browser cannot store vaults. Export every vault to a file.";
    } else if (!s.supported) {
      badge.className = "wds-badge wds-badge--warning";
      badge.textContent = "Unknown";
      $("storage-detail").textContent = "This browser does not report whether storage is persistent. Keep backups.";
    } else if (s.persisted) {
      badge.className = "wds-badge wds-badge--success";
      badge.textContent = "Persistent";
      $("storage-detail").textContent = "The browser will not clear this data automatically. Keep backups anyway.";
    } else {
      badge.className = "wds-badge wds-badge--warning";
      badge.textContent = "Best effort";
      $("storage-detail").textContent = "The browser may clear this data when space is low. Keep backups of every vault.";
    }
    $("storage-usage").textContent = s.quota ? `${formatBytes(s.usage)} used of about ${formatBytes(s.quota)}` : "";
    $("request-persist").hidden = !s.supported || s.persisted || !store;
  };

  $("request-persist").addEventListener("click", async () => {
    const r = await requestPersistence();
    if (r.granted) notify.success("Storage is now persistent");
    else notify.warning("The browser did not make storage persistent", { message: "Keep backups of every vault." });
    await renderStorage();
  });

  // ---- import ----
  const baseName = (file) => file.name.replace(/\.[^.]*$/, "").slice(0, 64) || "Imported vault";

  /** The warning to show before a copy that is not simply the newest one replaces what this browser has seen. */
  function importWarning(history, existing, seen, report) {
    const replaces = existing ? " It replaces the copy stored in this browser." : "";
    if (history === "rollback") {
      return {
        title: "This copy is older than one you have already seen",
        message: `It ends at event ${report.headSeq}, but this browser has seen event ${seen.seq}. It may be an old backup, or later changes may have been removed from it.${replaces} If you import it, this browser tracks it from now on.`,
        confirmLabel: "Import the older copy", danger: true,
      };
    }
    if (history === "fork") {
      return {
        title: "This copy has a different history",
        message: `Event ${seen.seq} of this vault is different from the one this browser has seen, so the two copies diverged. One of them was changed somewhere else.${replaces} If you import it, this browser tracks it from now on.`,
        confirmLabel: "Import it anyway", danger: true,
      };
    }
    return {
      title: "Replace the stored copy with this newer one?",
      message: `This file continues the history this browser holds, up to event ${report.headSeq}.${replaces}`,
      confirmLabel: "Replace", danger: false,
    };
  }

  async function importFile(file) {
    const bytes = await readFile(file);
    const first = await client.call("verifyVault", { vault: bytes });
    const id = first.vaultId;
    if (currentSession()?.id === id) {
      notify.error("This vault is open", { message: "Lock it before importing another copy of it." });
      return;
    }
    const [seen, existing] = await Promise.all([store.getHead(id), store.get(id)]);
    let report = first;
    let history = "new";
    if (seen) {
      report = await client.call("verifyVault", { vault: bytes, seenSeq: seen.seq, seenHead: seen.head });
      history = report.history;
    }
    if (history === "same" && existing) {
      notify.info("Already in this browser", { message: "This is the copy that is stored here; nothing changed." });
      return;
    }
    const risky = history === "rollback" || history === "fork";
    if (existing || risky) {
      if (!(await confirm(importWarning(history, existing, seen, report)))) return;
    }
    await saveVault({ client, store, bytes, name: existing ? undefined : baseName(file), force: risky });
    await store.markBackedUp(id, report.headSeq); // the file it came from is a backup of exactly this
    notify.success(existing ? "Vault replaced" : "Vault imported", { message: "Open it with its owner key file and passphrase." });
  }

  $("import-vault").addEventListener("click", () => $("import-file").click());
  $("import-file").addEventListener("change", async () => {
    const file = $("import-file").files[0];
    $("import-file").value = "";
    if (!file || !client || !store) return;
    try {
      await importFile(file);
    } catch (err) {
      notify.error("Could not import that file", { message: describeError(err), duration: 0 });
    }
    await refresh();
  });

  const refresh = async () => { await render(); await renderStorage(); };
  addEventListener("focus", () => { refresh().catch(() => {}); });
  return {
    refresh,
    /** Importing becomes available once the cryptography module has started. */
    setClient(c) { client = c; $("import-vault").disabled = !c || !store; },
  };
}
