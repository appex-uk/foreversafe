export const SYNC_STATUS = Object.freeze({
  synced: "Synced",
  waiting: "Saved locally, waiting",
  offline: "Offline",
  contended: "Needs attention",
  revoked: "Revoked",
  unavailable: "Unavailable",
});

export function backoffDelay(attempt, retryAfterSeconds = null) {
  if (retryAfterSeconds !== null) {
    const seconds = Math.max(1, Number(retryAfterSeconds) || 1);
    return seconds * 1000;
  }
  const exponent = Math.min(Math.max(0, attempt), 9);
  const base = Math.min(5000, 1000 * (2 ** exponent));
  const jitter = Math.floor(Math.random() * 250);
  return base + jitter;
}

export function classifyResponse(status, problem = "") {
  if (status === 409 && problem === "version_conflict") return "rebase";
  if (status === 409 && problem === "stale_policy") return "refresh_policy";
  if (status === 409 && problem === "epoch_changed") return "restore_epoch";
  if (status === 401) return "reauthenticate";
  if (status === 403 || status === 404) return "revoked";
  if (status === 423) return "needs_attention";
  if (status === 429) return "rate_limited";
  if (status === 422) return "stop";
  if (status >= 500 || status === 0) return "offline";
  if (status >= 200 && status < 300) return "applied";
  return "needs_attention";
}

const encoder = new TextEncoder();

/** Serializes a vault-scoped sealed pending export without exposing operation plaintext. */
export async function serializeUnsynced(store, vaultId) {
  if (!store) throw new Error("a store is required");
  const pending = await store.listPending();
  const entries = pending
    .filter((entry) => {
      if (!vaultId) return true;
      const entryVault = entry.vaultId ?? entry.id.split("/", 1)[0];
      return entryVault === vaultId;
    })
    .map((entry) => ({
      id: entry.id,
      snapshot: Array.from(entry.snapshot),
      operationCount: Number.isInteger(entry.operationCount) ? entry.operationCount : 1,
      compartmentId: entry.compartmentId ?? null,
    }));
  if (!entries.length) return new Uint8Array();
  return encoder.encode(JSON.stringify({
    format: "foreversafe-unsynced",
    version: 1,
    vaultId: vaultId ?? null,
    entries,
  }));
}

export class PerItemSyncFlusher {
  constructor({ store, client = null, fetchImpl = globalThis.fetch } = {}) {
    if (!store) throw new Error("a store is required");
    this.store = store;
    this.client = client;
    this.fetchImpl = fetchImpl;
    this.locks = new Map();
  }

  async #withLock(itemId, fn) {
    if (globalThis.navigator?.locks?.request) {
      return navigator.locks.request(`foreversafe:item:${itemId}`, fn);
    }
    const previous = this.locks.get(itemId) ?? Promise.resolve();
    const current = previous.catch(() => {}).then(fn);
    this.locks.set(itemId, current);
    try {
      return await current;
    } finally {
      if (this.locks.get(itemId) === current) this.locks.delete(itemId);
    }
  }

  async prepareAndSend({
    itemId, url, body, idempotencyKey, headers = {}, rebase = null, refreshPolicy = null,
    vaultId = null, compartmentId = null, session = null,
  }) {
    return this.#withLock(itemId, async () => {
      const request = {
        itemId,
        url,
        body: typeof body === "string" ? body : JSON.stringify(body),
        idempotencyKey,
        headers: { ...headers },
      };
      let snapshot = encoder.encode(JSON.stringify(request));
      if (this.client && session && vaultId && compartmentId) {
        const sealed = await this.client.call("sealPending", {
          session, vaultId, compartmentId, plaintext: snapshot,
        });
        snapshot = sealed.snapshot;
      }
      await this.store.putPending(itemId, snapshot, vaultId, 1, compartmentId);

      let retry = 0;
      while (retry < 5) {
        const response = await this.fetchImpl(request.url, {
          method: "PUT",
          headers: { ...request.headers, "Idempotency-Key": request.idempotencyKey },
          body: request.body,
        }).catch(() => null);
        if (!response) {
          await new Promise((resolve) => setTimeout(resolve, backoffDelay(retry)));
          retry++;
          continue;
        }
        let problem = "";
        if (!response.ok) {
          try {
            problem = (await response.clone().json())?.code ?? "";
          } catch {}
        }
        const result = classifyResponse(response.status, problem);
        if (result === "applied") {
          await this.store.deletePending(itemId);
          return { status: "synced", response };
        }
        if (result === "rebase" && rebase) {
          const next = await rebase(request, response);
          if (next) {
            request.body = next.body;
            request.idempotencyKey = next.idempotencyKey ?? request.idempotencyKey;
            let snapshot = encoder.encode(JSON.stringify(request));
            if (this.client && session && vaultId && compartmentId) {
              const sealed = await this.client.call("sealPending", {
                session, vaultId, compartmentId, plaintext: snapshot,
              });
              snapshot = sealed.snapshot;
            }
            await this.store.putPending(itemId, snapshot, vaultId, 1, compartmentId);
            retry++;
            continue;
          }
        }
        if (result === "refresh_policy" && refreshPolicy) {
          const refreshed = await refreshPolicy(request, response);
          if (refreshed) {
            if (typeof refreshed === "object") {
              if (typeof refreshed.body === "string") request.body = refreshed.body;
              if (refreshed.idempotencyKey) request.idempotencyKey = refreshed.idempotencyKey;
              let snapshot = encoder.encode(JSON.stringify(request));
              if (this.client && session && vaultId && compartmentId) {
                const sealed = await this.client.call("sealPending", {
                  session, vaultId, compartmentId, plaintext: snapshot,
                });
                snapshot = sealed.snapshot;
              }
              await this.store.putPending(itemId, snapshot, vaultId, 1, compartmentId);
            }
            continue;
          }
        }
        if (result === "rate_limited") {
          const seconds = response.headers?.get?.("Retry-After");
          await new Promise((resolve) => setTimeout(resolve, backoffDelay(retry, seconds)));
          retry++;
          continue;
        }
        if (result === "offline") {
          await new Promise((resolve) => setTimeout(resolve, backoffDelay(retry)));
          retry++;
          continue;
        }
        if (result === "revoked") {
          await this.store.putConflict(itemId, { status: "revoked", itemId });
          return { status: "revoked", response };
        }
        return { status: result, response };
      }
      await this.store.putConflict(itemId, { status: "contended", itemId });
      return { status: "contended" };
    });
  }

  /** Restores and resends every exact prepared request after a page or worker restart. */
  async resumePrepared({ rebase = null, refreshPolicy = null, session = null } = {}) {
    const pending = await this.store.listPending();
    const decoder = new TextDecoder();
    const results = [];
    for (const entry of pending) {
      let request;
      try {
        let plaintext = entry.snapshot;
        if (this.client && session && entry.vaultId && entry.compartmentId) {
          const opened = await this.client.call("openPending", {
            session,
            vaultId: entry.vaultId,
            compartmentId: entry.compartmentId,
            snapshot: entry.snapshot,
          });
          plaintext = opened.plaintext;
        }
        request = JSON.parse(decoder.decode(plaintext));
      } catch {
        await this.store.putConflict(entry.id, { status: "needs_attention", itemId: entry.id, reason: "prepared_request_unreadable" });
        continue;
      }
      if (!request?.itemId || !request?.url || typeof request?.body !== "string" || typeof request?.idempotencyKey !== "string") {
        await this.store.putConflict(entry.id, { status: "needs_attention", itemId: entry.id, reason: "prepared_request_invalid" });
        continue;
      }
      results.push(await this.prepareAndSend({
        itemId: request.itemId,
        url: request.url,
        body: request.body,
        idempotencyKey: request.idempotencyKey,
        headers: request.headers ?? {},
        rebase,
        refreshPolicy,
        vaultId: entry.vaultId,
        compartmentId: entry.compartmentId,
        session,
      }));
    }
    return results;
  }
}

export class HostedSyncClient {
  constructor({ store, fetchImpl = globalThis.fetch, baseURL = "" } = {}) {
    if (!store) throw new Error("a store is required");
    this.store = store;
    this.fetchImpl = fetchImpl;
    this.baseURL = baseURL;
  }

  async startSession({ vaultId, compartmentId, epoch = 0, limit = 1000 }) {
    const cursorId = `${vaultId}/${compartmentId}`;
    const cursor = await this.store.getCursor(cursorId);
    const after = cursor?.changeSeq ?? 0;
    let nextCursor = 0;
    let restoreEpoch = epoch || cursor?.restoreEpoch || 0;
    let headChangeSeq = 0;
    let hasMore = false;
    let entries = [];
    while (true) {
      const pageURL = `${this.baseURL}/api/v1/vaults/${encodeURIComponent(vaultId)}/compartments/${encodeURIComponent(compartmentId)}/changes?after=${nextCursor}&epoch=${encodeURIComponent(restoreEpoch)}&limit=${encodeURIComponent(limit)}`;
      const response = await this.fetchImpl(pageURL, { method: "GET", headers: { Accept: "application/json" } });
      if (!response.ok) {
        let problem = {};
        try { problem = await response.clone().json(); } catch {}
        if ((problem.code || "") === "epoch_changed") {
          const currentEpoch = Number(problem.currentEpoch ?? 0);
          await this.store.setCursor(cursorId, currentEpoch, 0);
        }
        const error = new Error(problem.detail || "Hosted synchronization failed");
        error.code = problem.code || classifyResponse(response.status, "");
        error.status = response.status;
        error.currentEpoch = problem.currentEpoch;
        throw error;
      }
      const page = await response.json();
      entries.push(...(page.content ?? []).map((entry) => ({
        objectId: entry.objectId,
        version: entry.version,
        changeSeq: entry.changeSeq,
        kind: entry.kind,
        size: entry.size,
      })));
      nextCursor = page.nextCursor;
      restoreEpoch = page.restoreEpoch;
      headChangeSeq = page.headChangeSeq;
      hasMore = page.hasMore;
      if (!hasMore) break;
    }
    await this.store.setCursor(cursorId, restoreEpoch, nextCursor);
    return {
      entries,
      after,
      restoreEpoch,
      nextCursor,
      headChangeSeq,
      hasMore,
      fullList: true,
    };
  }

  async exportUnsynced(vaultId) {
    const bytes = await serializeUnsynced(this.store, vaultId);
    return bytes.length ? new Blob([bytes], { type: "application/json" }) : null;
  }
}
