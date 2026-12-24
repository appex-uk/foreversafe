// Backups of a vault file. Browser storage can be cleared, so the vault file is the real
// backup (decision Q-13): this tracks which events of each vault are in a file the user has
// downloaded, prompts after every change, and exports and imports vault files.

import { $, download, fileSafe } from "/dom.js";
import { currentSession } from "/session.js";
import { notify } from "/notify.js";
import { describeError } from "/messages.js";

const backupHead = (rec) => globalThis.wails ? rec.desktopBackedUpSeq : rec.backedUpSeq;

/** How many signed events of a stored vault are not in any downloaded file. */
export const pendingChanges = (rec) =>
  backupHead(rec) == null ? rec.headSeq + 1 : Math.max(0, rec.headSeq - backupHead(rec));

/** "Never backed up", "2 changes not backed up" or "" when everything is in a backup. */
export function backupSummary(rec) {
  const n = pendingChanges(rec);
  if (n === 0) return "";
  return backupHead(rec) == null ? "Never backed up" : `${n} change${n === 1 ? "" : "s"} not backed up`;
}

/** Downloads a stored vault exactly as stored and records the backup. */
export async function exportStored({ store, id }) {
  const rec = await store.get(id);
  if (!rec) throw new Error("This vault is no longer stored in this browser.");
  if (!(await download(`${fileSafe(rec.name)}.fsv`, rec.bytes))) return false;
  await store.markBackedUp(id, rec.headSeq);
  return true;
}

/** Downloads vault bytes the caller holds (verified first, which also yields the id and head) and records the backup. */
export async function backupBytes({ client, store, name, bytes }) {
  const report = await client.call("verifyVault", { vault: bytes });
  if (!(await download(`${fileSafe(name)}.fsv`, bytes))) return false;
  await store?.markBackedUp(report.vaultId, report.headSeq);
  return true;
}

/** The dismissible prompt on the vault screen. It returns after any change, and after the next unlock. */
export function initBackupPrompt({ store, onChange = () => {} }) {
  let dismissedAt = null; // the head the user said "later" to

  async function refresh() {
    const s = currentSession();
    const rec = s && store ? (await store.list()).find((v) => v.id === s.id) : null;
    const n = rec ? pendingChanges(rec) : 0;
    const show = Boolean(rec) && n > 0 && dismissedAt !== rec.headSeq;
    $("backup-prompt").hidden = !show;
    if (!show) return;
    $("backup-reason").textContent = backupHead(rec) == null
      ? "This vault has never been saved to a file. Browsers can lose their data, and the vault file is the copy that protects you."
      : `${n} change${n === 1 ? "" : "s"} since your last backup. The vault file is the copy that protects you if this browser loses its data.`;
  }

  $("backup-download").addEventListener("click", async () => {
    const s = currentSession();
    if (!s) return;
    try {
      if (await exportStored({ store, id: s.id })) {
        await refresh();
        onChange();
      }
    } catch (err) {
      notify.error("Could not save the vault file", { message: describeError(err) });
    }
  });
  $("backup-dismiss").addEventListener("click", async () => {
    const s = currentSession();
    const rec = s && store ? (await store.list()).find((v) => v.id === s.id) : null;
    dismissedAt = rec ? rec.headSeq : null;
    await refresh();
  });

  return { refresh, forget() { dismissedAt = null; $("backup-prompt").hidden = true; } };
}
