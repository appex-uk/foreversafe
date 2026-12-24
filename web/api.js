// Promise-based client for the Wasm module running in a Web Worker
// (docs/wasm-api.md). Failures reject with an ApiError carrying the module's
// stable error code, so screens can show the right message without parsing text.

export class ApiError extends Error {
  constructor(code, message, extra = {}) {
    super(message);
    this.name = "ApiError";
    this.code = code;
    this.extra = extra;
  }
}

const hex = (buffer) => [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");

/** The SHA-256 pins that index.html carries for the files a Worker loads: { "worker.js": hex, ... }. */
export function readPins(doc = document) {
  try {
    return JSON.parse(doc.querySelector('meta[name="foreversafe-pins"]')?.content ?? "{}");
  } catch {
    return {};
  }
}

/** Fetches a file the browser cannot check by itself and compares it with its pin. Throws ApiError("integrity_failed"). */
async function verifyPinned(url, name, pins) {
  const pinned = pins[name];
  if (!pinned) throw new ApiError("integrity_failed", `this page has no pinned hash for ${name}, so it was not run`);
  if (!globalThis.crypto?.subtle) throw new ApiError("integrity_failed", `this browser context cannot hash ${name} (a secure context is needed), so it was not run`);
  const response = await fetch(url, { cache: "no-store" });
  if (!response.ok) throw new ApiError("module_unavailable", `${name}: HTTP ${response.status}`);
  const got = hex(await crypto.subtle.digest("SHA-256", await response.arrayBuffer()));
  if (got !== pinned) {
    throw new ApiError("integrity_failed", `${name} does not match the hash pinned in this page (pinned ${pinned.slice(0, 16)}…, delivered ${got.slice(0, 16)}…), so it was not run`);
  }
}

/**
 * Starts the worker and resolves once the module is ready. The files the Worker loads are checked
 * against the hashes pinned in the page first (worker.js and wasm_exec.js here, foreversafe.wasm inside
 * the worker, which runs exactly the bytes it hashed). Rejects with an ApiError: "integrity_failed"
 * when a file does not match its pin, "module_unavailable" when it cannot load.
 */
export async function createClient({ workerURL = "/worker.js", pins = readPins() } = {}) {
  await verifyPinned(workerURL, "worker.js", pins);
  await verifyPinned("/wasm_exec.js", "wasm_exec.js", pins);
  return start(workerURL, pins);
}

function start(workerURL, pins) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(workerURL);
    worker.postMessage({ type: "init", wasmSha256: pins["foreversafe.wasm"] });
    const pending = new Map();
    let nextId = 0;
    let settled = false;
    let closed = false;

    const failAll = (code, message) => {
      for (const p of pending.values()) p.reject(new ApiError(code, message));
      pending.clear();
    };

    const client = {
      /** Calls a module function; transfer lists ArrayBuffers to move rather than copy. */
      call(method, options = {}, { transfer = [] } = {}) {
        if (closed) return Promise.reject(new ApiError("closed", "the client was closed"));
        return new Promise((res, rej) => {
          const id = ++nextId;
          pending.set(id, { resolve: res, reject: rej });
          worker.postMessage({ id, method, options }, transfer);
        });
      },
      methods: [],
      /** Terminates the worker, which discards every unlocked vault held in its memory. */
      close() {
        closed = true;
        worker.terminate();
        failAll("closed", "the client was closed");
      },
    };

    worker.onmessage = ({ data }) => {
      if (data.type === "ready") {
        settled = true;
        client.methods = data.methods;
        resolve(client);
      } else if (data.type === "failed") {
        const code = data.code ?? "module_unavailable";
        if (!settled) { settled = true; worker.terminate(); reject(new ApiError(code, data.message)); }
        else failAll(code, data.message);
      } else {
        const p = pending.get(data.id);
        if (!p) return;
        pending.delete(data.id);
        if (data.error) p.reject(new ApiError(data.error.code, data.error.message, data.error.extra));
        else p.resolve(data.result);
      }
    };
    worker.onerror = (e) => {
      const message = e.message || "the worker failed";
      if (!settled) { settled = true; reject(new ApiError("module_unavailable", message)); }
      else failAll("worker_crashed", message);
    };
  });
}
