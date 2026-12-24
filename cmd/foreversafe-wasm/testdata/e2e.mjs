// Headless end-to-end run of the Wasm module under Node. It reads the golden
// files produced by the native build, drives every operation, and prints one
// RESULT line of JSON that wasm_test.go compares with native results.
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const [, , wasmPath, wasmExecPath, dataDir] = process.argv;
const require = createRequire(import.meta.url);
globalThis.require = require;
globalThis.fs = fs;
globalThis.path = path;
require(wasmExecPath); // defines globalThis.Go

const go = new Go();
const ready = new Promise((resolve) => { globalThis.onForeverSafeReady = resolve; });
const { instance } = await WebAssembly.instantiate(fs.readFileSync(wasmPath), go.importObject);
go.run(instance); // runs until the process exits
await Promise.race([ready, new Promise((_, rej) => setTimeout(() => rej(new Error("module never became ready")), 20000))]);
const ap = globalThis.foreversafe;

const b64 = (u8) => Buffer.from(u8).toString("base64");
const read = (n) => new Uint8Array(fs.readFileSync(path.join(dataDir, n)));
const GOLDEN_PASS = "golden-passphrase";
const PASS = "a long enough passphrase";
const out = { errors: {}, timings: {} };

function ok(res, what) {
  if (!res.ok) throw new Error(`${what} failed: ${res.code}: ${res.error}`);
  return res;
}
const code = (res) => (res.ok ? "ok" : res.code);
function same(a, b) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}
function time(name, fn) {
  const t = Date.now();
  const r = fn();
  out.timings[name] = Date.now() - t;
  return r;
}

out.version = ok(ap.version(), "version");

// 1. The golden vault, made by the native build.
const golden = read("golden.fsv");
out.goldenVerify = ok(ap.verifyVault({ vault: golden }), "verify golden");
const gs = time("unlock", () => ok(ap.unlock({ vault: golden, keyFile: read("owner.key"), passphrase: GOLDEN_PASS }), "unlock golden"));
out.goldenContacts = gs.contacts;
out.goldenPolicy = gs.policy;
out.goldenItems = gs.items;
ok(ap.lock({ session: gs.session }), "lock");

// 2. Recovery of the golden vault in Wasm with contacts 2, 4 and 5, no owner key.
const rr = ok(ap.recoveryRequest({ vault: golden, passphrase: PASS, now: 1800000000 }), "recovery request");
const shares = [];
out.goldenOffers = [];
for (const n of [2, 4, 5]) {
  const offer = ok(ap.openShare({ vault: golden, keyFile: read(`contact${n}.key`), passphrase: GOLDEN_PASS, request: rr.request }), `open share ${n}`);
  out.goldenOffers.push(offer.details);
  shares.push(ok(ap.releaseShare({ offer: offer.offer }), `release ${n}`).share);
  ok(ap.closeShare({ offer: offer.offer }), "close share");
}
out.goldenRequestFingerprint = rr.fingerprint;
const rec = time("recover", () => ok(ap.recover({ vault: golden, request: rr.request, keyFile: rr.keyFile, keyPassphrase: PASS,
  shares, newPassphrase: "the new owner passphrase", now: 1800000001 }), "recover golden"));
out.goldenRecovered = { vault: b64(rec.vault), ownerKeyFile: b64(rec.ownerKeyFile), usable: rec.usable, returned: rec.returned, contacts: rec.contacts };
ok(ap.lock({ session: rec.session }), "lock recovered");

// 3. A vault created in Wasm, used, extended and recovered, for native checks.
const people = [];
for (let i = 0; i < 6; i++) people.push(ok(ap.generateContactKey({ passphrase: PASS }), `contact key ${i}`));
const created = time("createVault", () => ok(ap.createVault({
  threshold: 3, passphrase: PASS, now: 1800000100,
  contacts: people.slice(0, 5).map((p, i) => ({ label: `Person ${i + 1}`, publicKey: p.publicKey })),
  riskAcknowledged: true,
  riskTextVersion: 1,
}), "create"));
const sid = created.session;

const blob = new Uint8Array(300 + 5000);
for (let i = 0; i < blob.length; i++) blob[i] = i % 256;
ok(ap.putItem({ session: sid, name: "github_pat", value: "ghp_xxxxxxxxxxxx", now: 1800000101 }), "put password");
ok(ap.putItem({ session: sid, name: "wifi", kind: "note", value: "line one\nline two ✓", now: 1800000102 }), "put note");
const afterDoc = ok(ap.putItem({ session: sid, name: "contract.pdf", kind: "document", value: blob, mime: "application/pdf", now: 1800000103 }), "put document");
out.wasmItems = afterDoc.items;
const gotDoc = ok(ap.getItem({ session: sid, name: "contract.pdf" }), "get document");
out.docRoundTrip = same(gotDoc.data, blob) && gotDoc.kind === "document" && gotDoc.mime === "application/pdf" && gotDoc.text === undefined;
const gotNote = ok(ap.getItem({ session: sid, name: "wifi" }), "get note");
out.noteRoundTrip = gotNote.text === "line one\nline two ✓";
out.replace = ok(ap.putItem({ session: sid, name: "github_pat", value: "ghp_new", replace: true, now: 1800000104 }), "replace").items.length;
out.rename = ok(ap.renameItem({ session: sid, oldName: "github_pat", newName: "github-renamed", now: 1800000105 }), "rename item").items;
out.removeMissing = code(ap.removeItem({ session: sid, name: "missing", now: 1800000106 }));
out.remove = ok(ap.removeItem({ session: sid, name: "github-renamed", now: 1800000107 }), "remove item").items;

const added = ok(ap.addContact({ session: sid, label: "Person 6", publicKey: people[5].publicKey, now: 1800000105 }), "add contact");
out.addedPolicy = added.policy;
out.added = added.added;
const rotated = ok(ap.rotateVault({ session: sid, removed: ["Person 6"], threshold: 3, now: 1800000106 }), "rotate vault");
out.rotatedPolicy = rotated.policy;
out.rotatedContacts = rotated.contacts.map((c) => c.label);
const wasmVault = ok(ap.vaultBytes({ session: sid }), "vault bytes").vault;
out.wasmVaultMatchesLastWrite = same(wasmVault, rotated.vault);
out.wasmVault = b64(wasmVault);
out.wasmOwnerKeyFile = b64(created.ownerKeyFile);
out.wasmVerify = ok(ap.verifyVault({ vault: wasmVault }), "verify wasm vault");
ok(ap.lock({ session: sid }), "lock");

// Recover that vault with contacts 6, 2 and 4 (new and old).
const rr2 = ok(ap.recoveryRequest({ vault: wasmVault, passphrase: PASS, now: 1800000106 }), "request 2");
const shares2 = [];
for (const i of [0, 2, 4]) {
  const o = ok(ap.openShare({ vault: wasmVault, keyFile: people[i].keyFile, passphrase: PASS, request: rr2.request }), `open ${i}`);
  shares2.push(ok(ap.releaseShare({ offer: o.offer }), "release").share);
  ap.closeShare({ offer: o.offer });
}
const rec2 = ok(ap.recover({ vault: wasmVault, request: rr2.request, keyFile: rr2.keyFile, keyPassphrase: PASS,
  shares: shares2, newPassphrase: "another new passphrase", now: 1800000107 }), "recover 2");
out.wasmRecovered = { vault: b64(rec2.vault), ownerKeyFile: b64(rec2.ownerKeyFile), items: rec2.items.length, usable: rec2.usable };
ok(ap.lock({ session: rec2.session }), "lock 2");

// 4. Error handling: stable codes, never a thrown exception.
const tampered = new Uint8Array(wasmVault);
const at = Buffer.from(tampered).indexOf('"ciphertext": "') + '"ciphertext": "'.length + 3;
tampered[at] = tampered[at] === 65 ? 66 : 65;
const s3 = ok(ap.unlock({ vault: wasmVault, keyFile: created.ownerKeyFile, passphrase: PASS }), "unlock again");
out.errors.wrongPassphrase = code(ap.unlock({ vault: wasmVault, keyFile: created.ownerKeyFile, passphrase: "not the passphrase" }));
out.errors.tamperedVault = code(ap.verifyVault({ vault: tampered }));
out.errors.notAVault = code(ap.verifyVault({ vault: "hello" }));
out.errors.duplicateItem = code(ap.putItem({ session: s3.session, name: "wifi", kind: "note", value: "x" }));
out.errors.missingItem = code(ap.getItem({ session: s3.session, name: "nope" }));
out.errors.binaryPassword = code(ap.putItem({ session: s3.session, name: "bin", value: new Uint8Array([255, 254]) }));
out.errors.missingOption = code(ap.unlock({ vault: wasmVault }));
out.errors.wrongType = code(ap.unlock({ vault: 42, keyFile: created.ownerKeyFile, passphrase: PASS }));
out.errors.shortPassphrase = code(ap.generateContactKey({ passphrase: "short" }));
out.errors.noShares = code(ap.recover({ vault: wasmVault, request: rr2.request, keyFile: rr2.keyFile, keyPassphrase: PASS, shares: [], newPassphrase: "yet another passphrase" }));
out.errors.sharesNotArray = code(ap.recover({ vault: wasmVault, request: rr2.request, keyFile: rr2.keyFile, keyPassphrase: PASS, shares: "x", newPassphrase: "yet another passphrase" }));
out.errors.notAContact = code(ap.openShare({ vault: wasmVault, keyFile: read("contact1.key"), passphrase: GOLDEN_PASS, request: rr2.request }));
out.errors.requestForOtherVault = code(ap.openShare({ vault: wasmVault, keyFile: people[0].keyFile, passphrase: PASS, request: rr.request }));
ok(ap.lock({ session: s3.session }), "lock 3");
out.errors.lockedSession = code(ap.listItems({ session: s3.session }));
out.errors.unknownOffer = code(ap.releaseShare({ offer: 9999 }));
out.errors.noArguments = code(ap.unlock());

// Pipes are written asynchronously: exit only once the output is flushed.
process.stdout.write("RESULT:" + JSON.stringify(out) + "\n", () => process.exit(0));
