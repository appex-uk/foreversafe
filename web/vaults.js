// Vault storage policy on top of the store and the Wasm client: verify before
// saving, remember the highest audit head, refuse rollbacks and forks unless the
// user insists, and keep the owner key file only on explicit opt-in.

import { StoreError } from "/store.js";

/** Thrown when a vault is older than, or diverges from, one already accepted. */
export class HistoryError extends Error {
  constructor(kind, seen, got) {
    super(kind === "rollback"
      ? `This copy is older than one already seen: it ends at event ${got.seq}, but event ${seen.seq} was seen before.`
      : `This copy has a different history from one already seen: event ${seen.seq} differs.`);
    this.name = "HistoryError";
    this.code = kind; // "rollback" | "fork"
    this.seen = seen;
    this.got = got;
  }
}

let persistenceAsked = false;

/** Asks the browser to keep this site's data (it may refuse); resolves with { supported, granted }. */
export async function requestPersistence(storage = globalThis.navigator?.storage) {
  if (!storage?.persist) return { supported: false, granted: false };
  persistenceAsked = true;
  try { return { supported: true, granted: await storage.persist() }; } catch { return { supported: true, granted: false }; }
}

/** { supported, persisted, usage, quota } for the browser storage card. */
export async function storageStatus(storage = globalThis.navigator?.storage) {
  if (!storage) return { supported: false, persisted: false, usage: 0, quota: 0 };
  const [persisted, estimate] = await Promise.all([
    storage.persisted ? storage.persisted().catch(() => false) : false,
    storage.estimate ? storage.estimate().catch(() => ({})) : {},
  ]);
  return { supported: true, persisted, usage: estimate.usage ?? 0, quota: estimate.quota ?? 0 };
}

/**
 * Verifies a vault and stores it. Returns { id, history, report, persistence } where history is
 * "new", "same" or "extends". A rollback or fork rejects with a HistoryError unless force is
 * set, in which case the older head becomes the new reference.
 */
export async function saveVault({ client, store, bytes, name, force = false }) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const first = await client.call("verifyVault", { vault: bytes });
    const id = first.vaultId;
    const seen = await store.getHead(id);
    let report = first;
    let history = "new";
    if (seen) {
      report = await client.call("verifyVault", { vault: bytes, seenSeq: seen.seq, seenHead: seen.head });
      history = report.history;
    }
    if ((history === "rollback" || history === "fork") && !force) {
      throw new HistoryError(history, { seq: seen.seq, head: seen.head }, { seq: report.headSeq, head: report.head });
    }
    try {
      await store.commit({
        id, name, bytes, headSeq: report.headSeq, head: report.head,
        expectHead: seen ? { seq: seen.seq, head: seen.head } : null,
      });
    } catch (e) {
      if (e instanceof StoreError && e.code === "stale_head") continue; // another tab saved first: check again
      throw e;
    }
    const persistence = persistenceAsked ? null : await requestPersistence();
    return { id, history, report, persistence };
  }
  throw new StoreError("busy", "another tab keeps changing this vault; try again");
}

export const KEY_FILE_WARNING = {
  title: "Store the owner key file in this browser?",
  message:
    "Your owner key file is protected by your passphrase. If you store it here, anyone who can copy this browser's data " +
    "gets both your vault and its key file, and only your passphrase stands in their way. " +
    "If the browser clears its data, the stored key file is gone: keep a copy somewhere else (you can download it " +
    "later). Your recovery contacts can help only if you have configured them. Without them, losing the owner key file " +
    "or its passphrase makes the vault permanently inaccessible.",
  confirmLabel: "Store on this device",
  cancelLabel: "Do not store",
};

/** Asks the opt-in question and, only if the user agrees, stores the key file. Resolves with whether it was stored. */
export async function rememberKeyFile({ store, vaultId, keyFile, confirm }) {
  if (!(await confirm(KEY_FILE_WARNING))) return false;
  await store.putKeyFile(vaultId, keyFile);
  return true;
}
