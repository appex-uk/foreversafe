// The browser's vault store, a thin wrapper over IndexedDB. It keeps opaque vault
// bytes exactly as given, the owner key file when the user opts in, and the
// highest audit head ever accepted for each vault (rollback detection, threat T-13).
// It knows nothing about cryptography and never parses a vault.
//
// Object stores (all keyed by the vault id, 32 hex characters):
//   vaults   { id, bytes }                                   the .fsv file, byte for byte
//   meta     { id, name, size, created, updated, headSeq, head, backedUpSeq, desktopBackedUpSeq }
//            backup sequences record the highest event handed to the user on each platform.
//   keyfiles { id, bytes }                                   passphrase-protected owner key file (opt-in)
//   heads    { id, seq, head, seen }                         highest head accepted; survives deleting the vault
//   bases    { id, bytes, version, seen }                    latest verified item/header bytes for offline reads
//   pending  { id, snapshot }                                sealed queued operations and prepared requests
//   cursors  { id, restoreEpoch, changeSeq }                 crash-safe compartment change-feed cursor
//   conflicts { id, note }                                  recoverable reconciliation notes; no plaintext
//   device   { id, deviceId }                                stable id used for idempotency and operation ids

const DB_VERSION = 2;

export class StoreError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "StoreError";
    this.code = code; // "unavailable" | "stale_head" | "not_found" | "failed"
  }
}

const request = (req) => new Promise((resolve, reject) => {
  req.onsuccess = () => resolve(req.result);
  req.onerror = () => reject(new StoreError("failed", req.error?.message ?? "IndexedDB request failed"));
});

/** Opens (creating if needed) the store. Rejects with a StoreError("unavailable") if IndexedDB cannot be used. */
export async function openStore({ name = "foreversafe", factory = globalThis.indexedDB } = {}) {
  if (!factory) throw new StoreError("unavailable", "this browser has no IndexedDB");
  const db = await new Promise((resolve, reject) => {
    let req;
    try { req = factory.open(name, DB_VERSION); } catch (e) { reject(new StoreError("unavailable", String(e.message ?? e))); return; }
    req.onupgradeneeded = () => {
      for (const store of ["vaults", "meta", "keyfiles", "heads", "bases", "pending", "cursors", "conflicts", "device"]) {
        if (!req.result.objectStoreNames.contains(store)) req.result.createObjectStore(store, { keyPath: "id" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(new StoreError("unavailable", req.error?.message ?? "cannot open the vault store"));
    req.onblocked = () => reject(new StoreError("unavailable", "the vault store is blocked by another tab"));
  });
  db.onversionchange = () => db.close(); // let a newer version of the page upgrade the schema
  return new Store(db);
}

class Store {
  constructor(db) { this.db = db; }

  /** Runs fn(stores) in one transaction and resolves with its result once the transaction has committed. */
  #tx(names, mode, fn) {
    return new Promise((resolve, reject) => {
      const tx = this.db.transaction(names, mode);
      const stores = Object.fromEntries(names.map((n) => [n, tx.objectStore(n)]));
      let result;
      tx.oncomplete = () => resolve(result);
      tx.onabort = () => reject(tx.error instanceof StoreError ? tx.error : new StoreError("failed", tx.error?.message ?? "transaction aborted"));
      tx.onerror = () => {};
      Promise.resolve().then(() => fn(stores)).then((r) => { result = r; }, (e) => { try { tx.abort(); } catch { /* already finished */ } reject(e); });
    });
  }

  /** Vault summaries, newest first, without loading the vault bytes. */
  async list() {
    return this.#tx(["meta", "keyfiles"], "readonly", async ({ meta, keyfiles }) => {
      const [all, withKey] = await Promise.all([request(meta.getAll()), request(keyfiles.getAllKeys())]);
      const keys = new Set(withKey);
      return all.map((m) => ({ ...m, hasKeyFile: keys.has(m.id) })).sort((a, b) => b.updated - a.updated);
    });
  }

  /** One vault with its bytes, or null. */
  async get(id) {
    return this.#tx(["meta", "vaults", "keyfiles"], "readonly", async ({ meta, vaults, keyfiles }) => {
      const [m, v, k] = await Promise.all([request(meta.get(id)), request(vaults.get(id)), request(keyfiles.count(id))]);
      return m && v ? { ...m, bytes: v.bytes, hasKeyFile: k > 0 } : null;
    });
  }

  /** The highest head ever accepted for a vault: { seq, head, seen } or null. */
  async getHead(id) {
    return this.#tx(["heads"], "readonly", ({ heads }) => request(heads.get(id)).then((h) => h ?? null));
  }

  async setObjectHead(id, { seq, head, status = "synced", acknowledged = false } = {}) {
    if (!Number.isInteger(seq) || seq < 0) throw new StoreError("failed", "object head seq must be a non-negative integer");
    if (typeof head !== "string") throw new StoreError("failed", "object head hash must be a string");
    return this.#tx(["heads"], "readwrite", ({ heads }) => {
      heads.put({ id, seq, head, seen: Date.now(), status, acknowledged });
    });
  }

  async getObjectHead(id) {
    return this.#tx(["heads"], "readonly", ({ heads }) => request(heads.get(id)).then((h) => h ?? null));
  }

  async acknowledgeObjectHead(id) {
    return this.#tx(["heads"], "readwrite", async ({ heads }) => {
      const saved = await request(heads.get(id));
      if (!saved) return null;
      const next = { ...saved, status: "acknowledged-unverified", acknowledged: true, seen: Date.now() };
      heads.put(next);
      return next;
    });
  }

  async observeObjectHead(id, { seq, head } = {}) {
    if (!Number.isInteger(seq) || seq < 0) throw new StoreError("failed", "object head seq must be a non-negative integer");
    if (typeof head !== "string") throw new StoreError("failed", "object head hash must be a string");
    return this.#tx(["heads"], "readwrite", async ({ heads }) => {
      const saved = await request(heads.get(id));
      if (!saved) {
        heads.put({ id, seq, head, seen: Date.now(), status: "unverified", acknowledged: false });
        return "unverified";
      }
      if (saved.seq === seq) {
        if (saved.head !== head) {
          heads.put({ ...saved, status: "fork", seen: Date.now() });
          return "fork";
        }
        return saved.acknowledged ? "synced" : "unverified";
      }
      if (seq < saved.seq) {
        heads.put({ ...saved, status: "rollback", seen: Date.now() });
        return "rollback";
      }
      heads.put({
        id,
        seq,
        head,
        seen: Date.now(),
        status: saved.acknowledged ? "synced" : "unverified",
        acknowledged: saved.acknowledged === true,
      });
      return saved.acknowledged ? "synced" : "unverified";
    });
  }

  /**
   * Stores a vault and records its head, atomically. expectHead is what the caller
   * based its decision on: null for "no head yet", or { seq, head }. If another tab
   * changed the head meanwhile this rejects with StoreError("stale_head") and nothing
   * is written, so the caller can re-check against the new head.
   */
  async commit({ id, name, bytes, headSeq, head, expectHead }) {
    if (!(bytes instanceof Uint8Array)) throw new StoreError("failed", "vault bytes must be a Uint8Array");
    return this.#tx(["vaults", "meta", "heads"], "readwrite", async ({ vaults, meta, heads }) => {
      const [current, previous] = await Promise.all([request(heads.get(id)), request(meta.get(id))]);
      if (expectHead !== undefined) {
        const same = expectHead === null ? current === undefined : current && current.seq === expectHead.seq && current.head === expectHead.head;
        if (!same) throw new StoreError("stale_head", "the vault changed in another tab");
      }
      const now = Date.now();
      vaults.put({ id, bytes });
      meta.put({
        id, name: name ?? previous?.name ?? `Vault ${id.slice(0, 8)}`, size: bytes.length,
        created: previous?.created ?? now, updated: now, headSeq, head,
        backedUpSeq: previous?.backedUpSeq ?? null,
        desktopBackedUpSeq: previous?.desktopBackedUpSeq ?? null,
      });
      heads.put({ id, seq: headSeq, head, seen: now });
    });
  }

  /** Records that a file holding the vault up to event seq was handed to the user. Never lowers it; ignores unknown vaults. */
  async markBackedUp(id, seq) {
    return this.#tx(["meta"], "readwrite", async ({ meta }) => {
      const m = await request(meta.get(id));
      const field = globalThis.wails ? "desktopBackedUpSeq" : "backedUpSeq";
      if (m && (m[field] ?? -1) < seq) meta.put({ ...m, [field]: seq });
    });
  }

  /** Removes a vault and its stored key file. The highest head seen is kept so an old copy is still flagged later. */
  async delete(id) {
    return this.#tx(["vaults", "meta", "keyfiles"], "readwrite", ({ vaults, meta, keyfiles }) => {
      vaults.delete(id); meta.delete(id); keyfiles.delete(id);
    });
  }

  /** Forgets the highest head seen for a vault, for example after deliberately restoring an older backup. */
  async forgetHead(id) {
    return this.#tx(["heads"], "readwrite", ({ heads }) => { heads.delete(id); });
  }

  async putKeyFile(id, bytes) {
    if (!(bytes instanceof Uint8Array)) throw new StoreError("failed", "key file bytes must be a Uint8Array");
    return this.#tx(["meta", "keyfiles"], "readwrite", async ({ meta, keyfiles }) => {
      if (!(await request(meta.get(id)))) throw new StoreError("not_found", "no such vault");
      keyfiles.put({ id, bytes });
    });
  }

  async getKeyFile(id) {
    return this.#tx(["keyfiles"], "readonly", ({ keyfiles }) => request(keyfiles.get(id)).then((k) => k?.bytes ?? null));
  }

  async deleteKeyFile(id) {
    return this.#tx(["keyfiles"], "readwrite", ({ keyfiles }) => { keyfiles.delete(id); });
  }

  /** Stores a complete sealed pending-queue snapshot in one atomic record. */
  async putPending(id, snapshot, vaultId = null, operationCount = 1, compartmentId = null) {
    if (!(snapshot instanceof Uint8Array)) throw new StoreError("failed", "pending snapshot must be a Uint8Array");
    if (!Number.isInteger(operationCount) || operationCount < 1) throw new StoreError("failed", "pending operation count must be positive");
    return this.#tx(["pending"], "readwrite", ({ pending }) => {
      pending.put({
        id,
        vaultId: typeof vaultId === "string" ? vaultId : null,
        compartmentId: typeof compartmentId === "string" ? compartmentId : null,
        operationCount,
        snapshot,
        updated: Date.now(),
      });
    });
  }

  async getPending(id) {
    return this.#tx(["pending"], "readonly", ({ pending }) => request(pending.get(id)).then((p) => p?.snapshot ?? null));
  }

  async deletePending(id) {
    return this.#tx(["pending"], "readwrite", ({ pending }) => { pending.delete(id); });
  }

  async countPending(vaultId = null) {
    return this.#tx(["pending"], "readonly", async ({ pending }) => {
      const all = await request(pending.getAll());
      return all.reduce((count, entry) => {
        const entryVault = entry.vaultId ?? entry.id.split("/", 1)[0];
        if (vaultId && entryVault !== vaultId) return count;
        return count + (Number.isInteger(entry.operationCount) ? entry.operationCount : 1);
      }, 0);
    });
  }

  async listPending() {
    return this.#tx(["pending"], "readonly", ({ pending }) => request(pending.getAll()));
  }

  /** Stores a verified ciphertext base; plaintext is never accepted or stored here. */
  async putBase(id, bytes, version) {
    if (!(bytes instanceof Uint8Array)) throw new StoreError("failed", "base bytes must be a Uint8Array");
    return this.#tx(["bases"], "readwrite", ({ bases }) => {
      bases.put({ id, bytes, version, seen: Date.now() });
    });
  }

  async getBase(id) {
    return this.#tx(["bases"], "readonly", ({ bases }) => request(bases.get(id)).then((b) => b ?? null));
  }

  /** Updates a compartment cursor with the restore epoch and change sequence it covers. */
  async setCursor(id, restoreEpoch, changeSeq) {
    return this.#tx(["cursors"], "readwrite", ({ cursors }) => {
      cursors.put({ id, restoreEpoch, changeSeq, seen: Date.now() });
    });
  }

  async getCursor(id) {
    return this.#tx(["cursors"], "readonly", ({ cursors }) => request(cursors.get(id)).then((c) => c ?? null));
  }

  /** Records reconciliation notes that contain no item plaintext. */
  async putConflict(id, note) {
    if (typeof note !== "object" || note === null) throw new StoreError("failed", "conflict note must be an object");
    return this.#tx(["conflicts"], "readwrite", ({ conflicts }) => {
      conflicts.put({ id, ...note, seen: Date.now() });
    });
  }

  async getConflict(id) {
    return this.#tx(["conflicts"], "readonly", ({ conflicts }) => request(conflicts.get(id)).then((c) => c ?? null));
  }

  async clearConflict(id) {
    return this.#tx(["conflicts"], "readwrite", ({ conflicts }) => { conflicts.delete(id); });
  }

  async getOrCreateDeviceId(id = "device") {
    return this.#tx(["device"], "readwrite", async ({ device }) => {
      const existing = await request(device.get(id));
      if (existing?.deviceId) return existing.deviceId;
      const bytes = crypto.getRandomValues(new Uint8Array(16));
      const deviceId = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
      device.put({ id, deviceId });
      return deviceId;
    });
  }

  close() { this.db.close(); }
}
