// Hosts the Wasm module in a Web Worker so that key derivation (Argon2id takes a
// few hundred milliseconds) never blocks the page. Protocol, one message each way:
//
//   page   -> worker  { type: "init", wasmSha256 }   (once, first: the hash foreversafe.wasm must have)
//   page   -> worker  { id, method, options }
//   worker -> page    { id, result } | { id, error: { code, message, extra } }
//   worker -> page    { type: "ready", methods } | { type: "failed", code, message }   (once, at start)
//
// Binary values travel as transferable ArrayBuffers, never copied.

importScripts("/wasm_exec.js");

const LOAD_TIMEOUT_MS = 60000;
const go = new Go();
let api = null;
let methods = new Set();

const hex = (buffer) => [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");

// The module is hashed and then instantiated from the very bytes that were hashed, so what runs is
// what was pinned. The page (whose own code is pinned) supplies the hash in its init message.
async function instantiate(pinned) {
  const response = await fetch("/foreversafe.wasm");
  if (!response.ok) throw new Error(`foreversafe.wasm: HTTP ${response.status}`);
  const bytes = await response.arrayBuffer();
  if (!pinned) throw new IntegrityError("this page has no pinned hash for foreversafe.wasm, so the module was not run");
  if (!self.crypto?.subtle) throw new IntegrityError("this browser context cannot hash foreversafe.wasm (a secure context is needed), so the module was not run");
  const got = hex(await crypto.subtle.digest("SHA-256", bytes));
  if (got !== pinned) {
    throw new IntegrityError(`foreversafe.wasm does not match the hash pinned in this page (pinned ${pinned.slice(0, 16)}…, delivered ${got.slice(0, 16)}…), so it was not run`);
  }
  return WebAssembly.instantiate(bytes, go.importObject);
}

class IntegrityError extends Error {}

let init;
const initialised = new Promise((resolve) => { init = resolve; });

const started = (async () => {
  const ready = new Promise((resolve) => { self.onForeverSafeReady = resolve; });
  const { instance } = await instantiate((await initialised).wasmSha256);
  go.run(instance).then(() => postMessage({ type: "failed", message: "the Wasm module exited" }));
  await Promise.race([
    ready,
    new Promise((_, reject) => setTimeout(() => reject(new Error("the Wasm module did not start")), LOAD_TIMEOUT_MS)),
  ]);
  api = self.foreversafe;
  methods = new Set(Object.keys(api).filter((k) => typeof api[k] === "function"));
  postMessage({ type: "ready", methods: [...methods] });
})().catch((err) => {
  postMessage({ type: "failed", code: err instanceof IntegrityError ? "integrity_failed" : "module_unavailable", message: String((err && err.message) || err) });
  throw err;
});
started.catch(() => {}); // already reported; callers awaiting it handle the rejection themselves

// Every ArrayBuffer behind a result's Uint8Arrays, so results are moved, not copied.
function buffers(value, out = new Set()) {
  if (value instanceof Uint8Array) out.add(value.buffer);
  else if (Array.isArray(value)) value.forEach((v) => buffers(v, out));
  else if (value && typeof value === "object") Object.values(value).forEach((v) => buffers(v, out));
  return out;
}

onmessage = async ({ data }) => {
  if (data.type === "init") { init(data); return; }
  const { id, method, options } = data;
  try {
    await started;
  } catch {
    postMessage({ id, error: { code: "module_unavailable", message: "the cryptography module failed to load" } });
    return;
  }
  if (!methods.has(method)) {
    postMessage({ id, error: { code: "unknown_method", message: `unknown method ${JSON.stringify(method)}` } });
    return;
  }
  const res = api[method](options);
  if (res.ok) {
    const { ok, ...result } = res;
    postMessage({ id, result }, [...buffers(result)]);
  } else {
    const { ok, code, error, ...extra } = res;
    postMessage({ id, error: { code, message: error, extra } });
  }
};
