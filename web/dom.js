// Small DOM helpers. Content is always set with textContent or element
// properties, never as HTML, so nothing a user types can become markup.

export const $ = (id) => document.getElementById(id);

export function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

export function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

/** "a1b2c3d4..." -> "a1b2 c3d4 ...", for reading a fingerprint aloud. */
export const groupHex = (hex) => hex.replace(/(.{4})(?=.)/g, "$1 ");

export const fileSafe = (s) => s.replace(/[^\w.-]+/g, "_").replace(/^_+|_+$/g, "") || "vault";

export async function download(name, bytes) {
  if (globalThis.wails) {
    const save = globalThis.go?.main?.App?.SaveFile;
    if (typeof save !== "function") throw new Error("Desktop file saving is unavailable.");
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return await save(name, btoa(binary));
  }
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  const a = el("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return true;
}

export async function readFile(file) {
  return new Uint8Array(await file.arrayBuffer());
}

/** Shows or clears an inline error under a WDS field. */
export function setFieldError(field, message) {
  field.classList.toggle("wds-field--invalid", Boolean(message));
  const text = field.querySelector(".wds-error-text");
  if (text) { text.textContent = message ?? ""; text.hidden = !message; }
}
