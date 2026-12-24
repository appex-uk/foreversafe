// Exercises the browser vault store, the save policy (rollback and fork detection, multi-tab
// races), the key-file opt-in, browser-storage status and the Vaults screen in a real browser.
import { findBrowser, launch } from "./cdp.mjs";

const [, , baseURL] = process.argv;
if (!findBrowser()) {
  console.log("SKIP:no Edge, Chrome or Chromium found (set FOREVERSAFE_BROWSER to use another)");
  process.exit(0);
}

const browser = await launch();
const page = await browser.newPage();
const out = {};
const ready = () => page.waitFor(() => document.documentElement.dataset.cryptoState === "ready", { timeout: 60000 });
const text = (sel) => page.text(sel).then((t) => t?.replace(/\s+/g, " ").trim());

await page.goto(baseURL + "/");
await ready();

// ---- 1. The raw store ----
out.raw = await page.evaluate(async () => {
  const { openStore, StoreError } = await import("/store.js");
  const { backoffDelay, classifyResponse, PerItemSyncFlusher, HostedSyncClient, serializeUnsynced } = await import("/sync.js");
  const code = (p) => p.then(() => "ok", (e) => (e instanceof StoreError ? e.code : "other: " + e));
  const same = (a, b) => a instanceof Uint8Array && a.length === b.length && a.every((x, i) => x === b[i]);
  const r = {};
  const name = "t-raw";
  await indexedDB.deleteDatabase(name);
  let s = await openStore({ name });
  const A = "a".repeat(32), B = "b".repeat(32), C = "c".repeat(32);
  const all = new Uint8Array(256).map((_, i) => i);
  const big = new Uint8Array(1 << 20).map((_, i) => (i * 31 + 7) & 255);

  await s.commit({ id: A, name: "First", bytes: all, headSeq: 0, head: "h0", expectHead: null });
  await new Promise((res) => setTimeout(res, 5));
  await s.commit({ id: B, name: "Big", bytes: big, headSeq: 3, head: "h3", expectHead: null });
  const list = await s.list();
  r.listOrder = list.map((v) => v.name);
  r.listHasNoBytes = list.every((v) => !("bytes" in v));
  r.listSizes = list.map((v) => v.size);
  r.listFlags = list.map((v) => v.hasKeyFile);
  const a = await s.get(A);
  r.exactBytes = same(a.bytes, all) && same((await s.get(B)).bytes, big);
  r.missing = await s.get(C);
  r.head = await s.getHead(A).then((h) => h && { seq: h.seq, head: h.head });
  r.noHead = await s.getHead(C);

  // Optimistic concurrency: a commit based on an out-of-date head writes nothing.
  r.staleWrong = await code(s.commit({ id: A, bytes: new Uint8Array([9]), headSeq: 5, head: "h5", expectHead: { seq: 7, head: "x" } }));
  r.staleNull = await code(s.commit({ id: A, bytes: new Uint8Array([9]), headSeq: 5, head: "h5", expectHead: null }));
  r.staleNewId = await code(s.commit({ id: C, bytes: new Uint8Array([9]), headSeq: 1, head: "h1", expectHead: { seq: 1, head: "x" } }));
  r.unchangedAfterStale = same((await s.get(A)).bytes, all) && (await s.get(C)) === null && (await s.getHead(C)) === null;
  r.notBytes = await code(s.commit({ id: C, bytes: "text", headSeq: 1, head: "h1" }));

  // A good commit keeps the name and creation time, and updates the rest.
  const before = (await s.list()).find((v) => v.id === A);
  await new Promise((res) => setTimeout(res, 5));
  await s.commit({ id: A, bytes: new Uint8Array([1, 2, 3]), headSeq: 1, head: "h1", expectHead: { seq: 0, head: "h0" } });
  const after = (await s.list()).find((v) => v.id === A);
  r.update = { name: after.name, created: after.created === before.created, newer: after.updated > before.updated, size: after.size, headSeq: after.headSeq };
  r.defaultName = await s.commit({ id: C, bytes: new Uint8Array([7]), headSeq: 0, head: "h" }).then(async () => (await s.get(C)).name);

  // Key files are separate and optional.
  r.keyUnknown = await code(s.putKeyFile("f".repeat(32), new Uint8Array([1])));
  r.keyNotBytes = await code(s.putKeyFile(A, "text"));
  await s.putKeyFile(A, all);
  r.keyListed = (await s.list()).find((v) => v.id === A).hasKeyFile;
  r.keyBytes = same(await s.getKeyFile(A), all) && (await s.get(A)).hasKeyFile;
  r.keyOthers = (await s.getKeyFile(B)) === null;

  // Reopening sees the same data.
  s.close();
  s = await openStore({ name });
  r.reopened = (await s.list()).length === 3 && same((await s.get(B)).bytes, big);

  // Offline state is additive: ciphertext bases, sealed queues, cursors and plaintext-free conflict notes persist.
  await s.putPending("vault-a", new Uint8Array([1, 2, 3]));
  r.pending = same(await s.getPending("vault-a"), new Uint8Array([1, 2, 3]));
  r.pendingCount = await s.countPending();
  r.pendingIds = (await s.listPending()).map((p) => p.id);
  await s.putBase("item-a", new Uint8Array([4, 5, 6]), 7);
  const base = await s.getBase("item-a");
  r.base = same(base?.bytes, new Uint8Array([4, 5, 6])) && base?.version === 7;
  await s.setCursor("vault-a/compartment-a", 3, 42);
  const cursor = await s.getCursor("vault-a/compartment-a");
  r.cursor = cursor?.restoreEpoch === 3 && cursor?.changeSeq === 42;
  await s.putConflict("item-a", { status: "changed_by", keyName: "Work" });
  r.conflict = (await s.getConflict("item-a"))?.status === "changed_by";
  const firstDeviceId = await s.getOrCreateDeviceId();
  r.deviceId = firstDeviceId.length === 32;
  r.deviceStable = await s.getOrCreateDeviceId() === firstDeviceId;
  await s.setObjectHead("item.item-a", { seq: 3, head: "h3", status: "unverified", acknowledged: false });
  const objectHead = await s.getObjectHead("item.item-a");
  r.objectHead = objectHead?.seq === 3 && objectHead?.head === "h3" &&
    objectHead?.status === "unverified" && objectHead?.acknowledged === false;
  r.objectTrust = await s.observeObjectHead("item.item-a", { seq: 3, head: "h3" }) === "unverified";
  await s.acknowledgeObjectHead("item.item-a");
  r.objectTrust = await s.observeObjectHead("item.item-a", { seq: 4, head: "h4" }) === "synced";
  r.objectRollback = await s.observeObjectHead("item.item-a", { seq: 2, head: "h2" }) === "rollback";
  r.syncResponse = [
    classifyResponse(409, "version_conflict"),
    classifyResponse(409, "stale_policy"),
    classifyResponse(409, "epoch_changed"),
    classifyResponse(200, ""),
  ].join(",");
  r.retryAfter = backoffDelay(0, 7) >= 7000;
  let feedRequests = 0;
  const hosted = new HostedSyncClient({
    store: s,
    fetchImpl: async (url) => {
      feedRequests++;
      if (url.includes("epoch=99")) return {
        ok: false, status: 409,
        clone() { return { json: async () => ({ code: "epoch_changed", currentEpoch: 4 }) }; },
      };
      return {
        ok: true, status: 200,
        json: async () => ({
          content: [{ objectId: "item.item-a", version: 3, changeSeq: 12, kind: "item", size: 100 }],
          nextCursor: 12, restoreEpoch: 4, headChangeSeq: 12, hasMore: false,
        }),
      };
    },
  });
  r.fullList = await hosted.startSession({
    vaultId: "vault-a", compartmentId: "compartment-a", epoch: 4,
  }).then(async (page) => {
    const cursor = await s.getCursor("vault-a/compartment-a");
    return page.entries.length === 1 && cursor.restoreEpoch === 4 && cursor.changeSeq === 12;
  });
  r.epochChanged = await hosted.startSession({
    vaultId: "vault-a", compartmentId: "compartment-a", epoch: 99,
  }).then(() => false, (e) => e.code === "epoch_changed");
  r.feedRequests = feedRequests;
  let sends = 0;
  const fetchImpl = async () => {
    sends++;
    if (sends === 1) return {
      ok: false, status: 409,
      clone() { return { json: async () => ({ code: "version_conflict" }) }; },
      headers: new Headers(),
    };
    return { ok: true, status: 200, clone() { return { json: async () => ({}) }; }, headers: new Headers() };
  };
  const flusher = new PerItemSyncFlusher({ store: s, fetchImpl });
  let rebases = 0;
  const flushed = await flusher.prepareAndSend({
    itemId: "item-a", url: "/item-a", body: '{"seq":3}', idempotencyKey: "idem-a",
    rebase: async () => { rebases++; return { body: '{"seq":4}' }; },
  });
  r.flusher = flushed.status === "synced" && sends === 2 && rebases === 1 &&
    (await s.getPending("item-a")) === null;
  let resumeSends = [];
  const resumeFlusher = new PerItemSyncFlusher({
    store: s,
    fetchImpl: async (url, options) => {
      resumeSends.push({ url, body: options.body, idempotencyKey: options.headers["Idempotency-Key"] });
      return { ok: true, status: 200, clone() { return { json: async () => ({}) }; }, headers: new Headers() };
    },
  });
  await s.putPending("item-resume", new TextEncoder().encode(JSON.stringify({
    itemId: "item-resume",
    url: "/item-resume",
    body: '{"seq":8,"nonce":"keep-me"}',
    idempotencyKey: "idem-resume",
    headers: { "Content-Type": "application/json" },
  })));
  r.resume = await resumeFlusher.resumePrepared().then(async (results) => {
    const exact = resumeSends.length === 1 &&
      resumeSends[0].url === "/item-resume" &&
      resumeSends[0].body === '{"seq":8,"nonce":"keep-me"}' &&
      resumeSends[0].idempotencyKey === "idem-resume";
    return exact && (await s.getPending("item-resume")) === null;
  });
  await s.putPending("vault-a/compartment-a/item-a", new Uint8Array([10, 11, 12]));
  await s.putPending("vault-b/compartment-b/item-b", new Uint8Array([20, 21, 22]), "vault-b", 3);
  r.unsyncedCountA = await s.countPending("vault-a");
  r.unsyncedExport = await serializeUnsynced(s, "vault-a").then(async (bytes) => {
    const decoded = new TextDecoder().decode(bytes);
    const parsed = JSON.parse(decoded);
    return parsed.format === "foreversafe-unsynced" &&
      parsed.vaultId === "vault-a" &&
      parsed.entries.length >= 1 &&
      parsed.entries.some((entry) => entry.id === "vault-a/compartment-a/item-a") &&
      parsed.entries.every((entry) => entry.id.startsWith("vault-a"));
  });
  await s.deletePending("vault-a");
  r.pendingGone = (await s.getPending("vault-a")) === null;
  await s.clearConflict("item-a");
  r.conflictGone = (await s.getConflict("item-a")) === null;

  // Deleting a vault removes it and its key file but keeps the head, so an old copy is still flagged.
  await s.delete(A);
  r.deleted = { vault: await s.get(A), key: await s.getKeyFile(A), head: await s.getHead(A).then((h) => h?.seq) };
  await s.forgetHead(A);
  r.forgotten = await s.getHead(A);
  s.close();

  r.unavailable = await openStore({ factory: null }).then(() => "ok", (e) => (e instanceof StoreError ? e.code : "other"));
  return r;
});

// Data written above survives a page reload.
await page.reload();
await ready();
out.rawAfterReload = await page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const s = await openStore({ name: "t-raw" });
  const list = await s.list();
  s.close();
  await indexedDB.deleteDatabase("t-raw");
  return list.map((v) => v.name).sort();
});

// ---- 2. Saving vaults: verification, rollback, fork, races, persistence ----
out.policy = await page.evaluate(async () => {
  const { createClient, ApiError } = await import("/api.js");
  const { openStore } = await import("/store.js");
  const { saveVault, HistoryError, requestPersistence, storageStatus } = await import("/vaults.js");
  const pass = "a passphrase of enough length";
  const client = await createClient();
  const code = (p) => p.then(() => "ok", (e) => (e instanceof HistoryError || e instanceof ApiError ? e.code : "other: " + e));
  const r = {};

  const keys = [await client.call("generateContactKey", { passphrase: pass }), await client.call("generateContactKey", { passphrase: pass })];
  const created = await client.call("createVault", { threshold: 2, passphrase: pass,
    contacts: keys.map((k, i) => ({ label: `C${i}`, publicKey: k.publicKey })), riskAcknowledged: true, riskTextVersion: 1 });
  const v0 = created.vault;
  const v1 = (await client.call("putItem", { session: created.session, name: "a", value: "1" })).vault;
  const v2 = (await client.call("putItem", { session: created.session, name: "b", value: "2" })).vault;
  const other = await client.call("unlock", { vault: v1, keyFile: created.ownerKeyFile, passphrase: pass });
  const v2fork = (await client.call("putItem", { session: other.session, name: "c", value: "3" })).vault;
  const heads = {};
  for (const [n, v] of Object.entries({ v0, v1, v2, v2fork })) heads[n] = (await client.call("verifyVault", { vault: v })).headSeq;
  r.heads = heads;

  const fresh = async (name) => { await indexedDB.deleteDatabase(name); return openStore({ name }); };
  const bytesOf = async (s, id) => Array.from((await s.get(id)).bytes);
  let s = await fresh("t-policy");

  const first = await saveVault({ client, store: s, bytes: v1, name: "Personal" });
  r.first = { history: first.history, seq: first.report.headSeq, persistence: first.persistence && { supported: first.persistence.supported, granted: typeof first.persistence.granted } };
  const id = first.id;
  const second = await saveVault({ client, store: s, bytes: v2 });
  r.extends = second.history;
  r.noSecondPersistenceAsk = second.persistence === null;
  r.same = (await saveVault({ client, store: s, bytes: v2 })).history;
  r.nameKept = (await s.list())[0].name;

  const rb = await saveVault({ client, store: s, bytes: v1 }).then(() => null, (e) => e);
  r.rollback = { code: rb?.code, seen: rb?.seen.seq, got: rb?.got.seq, message: rb?.message, stored: JSON.stringify(await bytesOf(s, id)) === JSON.stringify(Array.from(v2)), head: (await s.getHead(id)).seq };
  const fk = await saveVault({ client, store: s, bytes: v2fork }).then(() => null, (e) => e);
  r.fork = { code: fk?.code, message: fk?.message, stored: JSON.stringify(await bytesOf(s, id)) === JSON.stringify(Array.from(v2)) };
  const forced = await saveVault({ client, store: s, bytes: v1, force: true });
  r.forced = { history: forced.history, head: (await s.getHead(id)).seq, stored: JSON.stringify(await bytesOf(s, id)) === JSON.stringify(Array.from(v1)) };
  r.extendsAgain = (await saveVault({ client, store: s, bytes: v2 })).history;

  const tampered = new Uint8Array(v2);
  const at = new TextDecoder().decode(tampered).indexOf('"ciphertext": "') + 18;
  tampered[at] = tampered[at] === 65 ? 66 : 65;
  r.tampered = await code(saveVault({ client, store: s, bytes: tampered }));
  r.junk = await code(saveVault({ client, store: s, bytes: new Uint8Array([1, 2, 3]) }));
  r.untouchedByBadSaves = JSON.stringify(await bytesOf(s, id)) === JSON.stringify(Array.from(v2)) && (await s.list()).length === 1;
  s.close();

  // Two tabs saving competing histories at once: exactly one wins, the other is told it forks.
  s = await fresh("t-race");
  await saveVault({ client, store: s, bytes: v1 });
  const s2 = await openStore({ name: "t-race" }); // a second connection, as another tab would have
  const race = await Promise.allSettled([saveVault({ client, store: s, bytes: v2 }), saveVault({ client, store: s2, bytes: v2fork })]);
  r.race = race.map((x) => (x.status === "fulfilled" ? "saved" : x.reason.code));
  const winner = (await s.getHead(id)).head;
  const reports = [await client.call("verifyVault", { vault: v2 }), await client.call("verifyVault", { vault: v2fork })];
  r.raceHeadIsOneOfThem = reports.some((x) => x.head === winner);
  // The same copy saved twice at once is fine.
  await indexedDB.deleteDatabase("t-race2");
  const s3 = await openStore({ name: "t-race2" });
  await saveVault({ client, store: s3, bytes: v1 });
  const s4 = await openStore({ name: "t-race2" });
  r.raceSame = (await Promise.allSettled([saveVault({ client, store: s3, bytes: v2 }), saveVault({ client, store: s4, bytes: v2 })])).map((x) => x.status);
  for (const x of [s, s2, s3, s4]) x.close();
  for (const n of ["t-policy", "t-race", "t-race2"]) await indexedDB.deleteDatabase(n);

  // Browser storage helpers with injected storage managers.
  r.persist = {
    granted: await requestPersistence({ persist: async () => true }),
    denied: await requestPersistence({ persist: async () => false }),
    throws: await requestPersistence({ persist: async () => { throw new Error("no"); } }),
    unsupported: await requestPersistence({}),
    status: await storageStatus({ persisted: async () => true, estimate: async () => ({ usage: 5, quota: 10 }) }),
    statusEmpty: await storageStatus(null),
    real: await storageStatus().then((x) => ({ supported: x.supported, usage: typeof x.usage, quota: x.quota > 0 })),
  };
  client.close();
  return r;
});

// ---- 3. The key-file opt-in ----
out.optIn = await page.evaluate(async () => {
  const { openStore } = await import("/store.js");
  const { rememberKeyFile, KEY_FILE_WARNING } = await import("/vaults.js");
  await indexedDB.deleteDatabase("t-optin");
  const s = await openStore({ name: "t-optin" });
  const id = "d".repeat(32);
  await s.commit({ id, bytes: new Uint8Array([1]), headSeq: 0, head: "h" });
  const keyFile = new Uint8Array([5, 6, 7]);
  const r = {};
  let asked = null;
  r.declined = await rememberKeyFile({ store: s, vaultId: id, keyFile, confirm: async (o) => { asked = o; return false; } });
  r.afterDecline = await s.getKeyFile(id);
  r.accepted = await rememberKeyFile({ store: s, vaultId: id, keyFile, confirm: async () => true });
  r.afterAccept = Array.from(await s.getKeyFile(id));
  r.warning = KEY_FILE_WARNING;
  r.askedWarning = asked === KEY_FILE_WARNING;
  s.close();
  await indexedDB.deleteDatabase("t-optin");
  return r;
});

// ---- 4. The Vaults screen ----
const setup = await page.evaluate(async () => {
  const { createClient } = await import("/api.js");
  const { openStore } = await import("/store.js");
  const { saveVault } = await import("/vaults.js");
  const pass = "a passphrase of enough length";
  const client = await createClient();
  const keys = [await client.call("generateContactKey", { passphrase: pass }), await client.call("generateContactKey", { passphrase: pass })];
  const contacts = keys.map((k, i) => ({ label: `C${i}`, publicKey: k.publicKey }));
  const store = await openStore(); // the app's own database
  const out = {};
  for (const name of ["Personal", "Work"]) {
    const c = await client.call("createVault", { threshold: 2, passphrase: pass, contacts, riskAcknowledged: true, riskTextVersion: 1 });
    const put = await client.call("putItem", { session: c.session, name: "x", value: "1" });
    const saved = await saveVault({ client, store, bytes: put.vault, name });
    out[name] = { id: saved.id, keyFile: Array.from(c.ownerKeyFile) };
  }
  await store.putKeyFile(out.Personal.id, new Uint8Array(out.Personal.keyFile));
  store.close();
  client.close();
  return out;
});
await page.reload();
await ready();
await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 2);
const rowSel = (id) => `tr[data-vault-id="${id}"]`;
out.ui = {};
out.ui.rows = await page.evaluate(() => [...document.querySelectorAll("#vault-rows tr")].map((tr) => [...tr.children].slice(0, 7).map((td) => td.textContent.trim())));
out.ui.setupIds = { Personal: setup.Personal.id.slice(0, 8), Work: setup.Work.id.slice(0, 8) };
out.ui.emptyHidden = await page.evaluate(() => document.getElementById("vault-empty").hidden);
out.ui.storage = { badge: await text("#storage-state"), usage: await text("#storage-usage"), detail: await text("#storage-detail") };

// Download the stored key file.
await page.click(`${rowSel(setup.Personal.id)} wds-menu-button button`);
await page.click(`${rowSel(setup.Personal.id)} .wds-menu-item:nth-of-type(2)`);
const dl = await browser.waitForDownload({ filename: "Personal.owner.key" });
out.ui.downloadMatches = dl.bytes.length === setup.Personal.keyFile.length && dl.bytes.every((b, i) => b === setup.Personal.keyFile[i]);

// Forget the stored key file: cancel first, then confirm.
const openMenu = (id) => page.click(`${rowSel(id)} wds-menu-button button`);
await openMenu(setup.Personal.id);
await page.click(`${rowSel(setup.Personal.id)} .wds-menu-item:nth-of-type(3)`);
await page.waitFor(() => !!document.querySelector("wds-modal[heading]")?.shadowRoot?.querySelector("dialog")?.open);
out.ui.forgetDialog = await page.evaluate(() => ({ heading: document.querySelector("wds-modal[heading]").getAttribute("heading"), body: document.querySelector("wds-modal[heading] p").textContent }));
await page.click("wds-modal[heading] .wds-btn--secondary");
await page.waitFor(() => !document.querySelector("wds-modal[heading]"));
out.ui.afterCancelForget = await text(`${rowSel(setup.Personal.id)} td:nth-child(7)`);
await openMenu(setup.Personal.id);
await page.click(`${rowSel(setup.Personal.id)} .wds-menu-item:nth-of-type(3)`);
await page.waitFor(() => !!document.querySelector("wds-modal[heading]")?.shadowRoot?.querySelector("dialog")?.open);
await page.click("wds-modal[heading] .wds-btn--danger");
out.ui.afterForget = await page.waitFor((id) => {
  const t = document.querySelector(`tr[data-vault-id="${id}"] td:nth-child(7)`)?.textContent.trim();
  return t === "Not stored" ? t : false;
}, { args: [setup.Personal.id] });
out.ui.keyGoneFromStore = await page.evaluate(async (id) => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  const k = await s.getKeyFile(id);
  s.close();
  return k;
}, setup.Personal.id);
out.ui.forgetToast = await page.waitFor(() => document.querySelector('wds-toast-container[position="bottom-left"]')?.shadowRoot?.querySelector(".toast")?.textContent.replace(/\s+/g, " ").trim());

// Delete "Work": cancel, then confirm. The remembered head survives.
await openMenu(setup.Work.id);
await page.click(`${rowSel(setup.Work.id)} .wds-menu-item--danger`);
await page.waitFor(() => !!document.querySelector("wds-modal[heading]")?.shadowRoot?.querySelector("dialog")?.open);
out.ui.deleteDialog = await page.evaluate(() => document.querySelector("wds-modal[heading]").getAttribute("heading"));
await page.click("wds-modal[heading] .wds-btn--secondary");
await page.waitFor(() => !document.querySelector("wds-modal[heading]"));
out.ui.rowsAfterCancelDelete = await page.evaluate(() => document.querySelectorAll("#vault-rows tr").length);
await openMenu(setup.Work.id);
await page.click(`${rowSel(setup.Work.id)} .wds-menu-item--danger`);
await page.waitFor(() => !!document.querySelector("wds-modal[heading]")?.shadowRoot?.querySelector("dialog")?.open);
await page.click("wds-modal[heading] .wds-btn--danger");
await page.waitFor(() => document.querySelectorAll("#vault-rows tr").length === 1);
out.ui.afterDelete = await page.evaluate(async (id) => {
  const { openStore } = await import("/store.js");
  const s = await openStore();
  const r = { vault: await s.get(id), head: (await s.getHead(id))?.seq };
  s.close();
  return r;
}, setup.Work.id);

// Storage card: stub a browser that has not granted persistence yet, then grant it through the button.
await page.evaluate(() => {
  let granted = false;
  navigator.storage.persisted = async () => granted;
  navigator.storage.persist = async () => { granted = true; return true; };
  window.dispatchEvent(new Event("focus"));
});
await page.waitFor(() => document.getElementById("storage-state").textContent === "Best effort" && !document.getElementById("request-persist").hidden);
out.ui.beforePersist = await text("#storage-state");
await page.click("#request-persist");
await page.waitFor(() => document.getElementById("storage-state").textContent === "Persistent");
out.ui.afterPersist = { badge: await text("#storage-state"), buttonHidden: await page.evaluate(() => document.getElementById("request-persist").hidden) };

// Delete the last vault: the empty state returns.
await openMenu(setup.Personal.id);
await page.click(`${rowSel(setup.Personal.id)} .wds-menu-item--danger`);
await page.waitFor(() => !!document.querySelector("wds-modal[heading]")?.shadowRoot?.querySelector("dialog")?.open);
await page.click("wds-modal[heading] .wds-btn--danger");
await page.waitFor(() => document.getElementById("vault-table").hidden);
out.ui.emptyAgain = await page.evaluate(() => !document.getElementById("vault-empty").hidden);

// ---- 5. A browser without IndexedDB ----
const noDb = await browser.newPage();
await noDb.send("Page.addScriptToEvaluateOnNewDocument", { source: "Object.defineProperty(globalThis, 'indexedDB', { value: undefined, configurable: true });" });
await noDb.goto(baseURL + "/");
await noDb.waitFor(() => document.getElementById("storage-state").textContent === "Unavailable");
out.noDb = {
  detail: await noDb.text("#storage-detail"),
  emptyShown: await noDb.evaluate(() => !document.getElementById("vault-empty").hidden),
  persistHidden: await noDb.evaluate(() => document.getElementById("request-persist").hidden),
  toast: await noDb.waitFor(() => document.querySelector("wds-toast-container")?.shadowRoot?.querySelector(".toast")?.textContent.replace(/\s+/g, " ").trim()),
};
out.noDb.violations = await noDb.violations();
out.noDb.exceptions = noDb.exceptions.map((e) => e.text);

// ---- verdict ----
await new Promise((r) => setTimeout(r, 300));
out.violations = await page.violations();
out.exceptions = page.exceptions.map((e) => `${e.target} ${e.text.split("\n")[0]}`);
out.consoleErrors = page.console.filter((c) => ["error", "warning"].includes(c.type)).map((c) => c.text);
out.requests = page.requests.map((r) => ({ method: r.method, url: new URL(r.url).pathname, status: r.status, failed: r.failed, hasBody: r.postData !== null }));
await browser.close();
process.stdout.write("RESULT:" + JSON.stringify(out) + "\n", () => process.exit(0));
