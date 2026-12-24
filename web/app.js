// Page bootstrap: starts the cryptography module in its Worker, shows its state,
// and offers a self-test that exercises the whole stack in memory.

import { createClient, ApiError } from "/api.js";
import { startRouter } from "/router.js";
import { openStore } from "/store.js";
import { initCreateView } from "/create-view.js";
import { initContactView } from "/contact-view.js";
import { initRecoverView } from "/recover-view.js";
import { initHelpView } from "/help-view.js";
import { initUnlockView } from "/unlock-view.js";
import { initVaultsView } from "/vaults-view.js";
import { initVaultView } from "/vault-view.js";
import { currentSession, startAutoLock } from "/session.js";
import { theme } from "/wds/wds.js";
import { notify } from "/notify.js";

const $ = (id) => document.getElementById(id);

const STATES = {
  loading: { badge: "wds-badge--neutral", label: "Loading" },
  ready: { badge: "wds-badge--success", label: "Ready" },
  failed: { badge: "wds-badge--danger", label: "Failed" },
};

function setState(name, detail = "") {
  const s = STATES[name];
  document.documentElement.dataset.cryptoState = name;
  const badge = $("crypto-status");
  badge.className = `wds-badge ${s.badge}`;
  badge.textContent = s.label;
  $("crypto-detail").textContent = detail;
  $("module-ready").hidden = name !== "ready";
  $("module-failed").hidden = name !== "failed";
  $("self-test").disabled = name !== "ready";
}

function showSuite(v) {
  $("suite-kem").textContent = v.kem;
  $("suite-sig").textContent = v.signature;
  $("suite-aead").textContent = v.aead;
  $("suite-kdf").textContent = v.kdf;
  $("suite-format").textContent = `version ${v.formatVersion}`;
}

// A throwaway vault, created, changed, locked and unlocked entirely in memory,
// with random passphrases that are never shown. It proves the module and its
// key derivation, KEM, signature and AEAD all work in this browser.
async function selfTest(client) {
  const random = () => crypto.getRandomValues(new Uint8Array(16)).reduce((s, b) => s + b.toString(16).padStart(2, "0"), "");
  const pass = random();
  const started = performance.now();
  const [a, b] = [await client.call("generateContactKey", { passphrase: pass }), await client.call("generateContactKey", { passphrase: pass })];
  const created = await client.call("createVault", {
    threshold: 2, passphrase: pass,
    contacts: [{ label: "A", publicKey: a.publicKey }, { label: "B", publicKey: b.publicKey }],
    riskAcknowledged: true,
    riskTextVersion: 1,
  });
  const privateCompartment = await client.call("createCompartment", {
    session: created.session, name: "Private", private: true,
  });
  const compartmentId = privateCompartment.compartments[privateCompartment.compartments.length - 1].id;
  const compartmentKey = await client.call("generateCompartmentKey", { passphrase: pass });
  await client.call("addPrivateRecipient", {
    session: created.session, compartmentId,
    kemPublic: compartmentKey.kemPublic, sigPublic: compartmentKey.sigPublic,
  });
  const privateStored = await client.call("putItem", {
    session: created.session, compartmentId, name: "private-probe", value: pass,
  });
  const stored = await client.call("putItem", { session: created.session, name: "probe", value: pass });
  const scoped = await client.call("unlockScoped", {
    vault: privateStored.vault, keyFile: compartmentKey.keyFile,
    passphrase: pass, compartmentId, slotIndex: 1,
  });
  const scopedItem = await client.call("getScopedItem", { session: scoped.session, name: "private-probe" });
  await client.call("lockScoped", { session: scoped.session });
  await client.call("lock", { session: created.session });
  const reopened = await client.call("unlock", { vault: stored.vault, keyFile: created.ownerKeyFile, passphrase: pass });
  const item = await client.call("getItem", { session: reopened.session, name: "probe" });
  await client.call("lock", { session: reopened.session });
  const report = await client.call("verifyVault", { vault: stored.vault });
  if (item.text !== pass || scopedItem.text !== pass || report.events !== 4) throw new Error("the round trip returned unexpected data");
  return Math.round(performance.now() - started);
}

const AUTO_LOCK_MS = 5 * 60 * 1000;

async function main() {
  $("theme-toggle").addEventListener("click", () => theme.toggle());
  document.addEventListener("click", (event) => {
    if (!event.target.closest("[data-key-help]")) return;
    event.preventDefault();
    $("key-help").open();
  });
  $("key-help-contact").addEventListener("click", () => {
    $("key-help").close();
    $("contact-drawer").close();
  });

  // The vault list works without the cryptography module; only saving and unlocking need it.
  let store = null;
  try {
    store = await openStore();
  } catch (err) {
    notify.error("This browser cannot store vaults", { message: err.message, duration: 0 });
  }
  const navigate = (name) => { location.hash = `#/${name}`; };
  const views = {};

  // Starts the screens that need the module (or explain its absence). Runs once the module has started or failed.
  function startScreens(client) {
    views.vaults.setClient(client);
    views.vault = initVaultView({ client, store, navigate });
    views.unlock = initUnlockView({ client, store, navigate, persist: views.vault.persist });
    views.create = initCreateView({ client, store, navigate });
    views.contact = initContactView({ client });
    views.recover = initRecoverView({ client, store, navigate });
    views.help = initHelpView({ client });
    startAutoLock({
      ms: AUTO_LOCK_MS,
      onLock: async () => {
        if (!currentSession()) return;
        await views.vault.lock({ quiet: true });
        notify.info("Vault locked", { message: "It was open for a while with no activity." });
      },
    });
    dispatchEvent(new HashChangeEvent("hashchange")); // run the hooks for the screen already showing
    if (pendingOpen) { const id = pendingOpen; pendingOpen = null; views.unlock.open(id); }
  }

  // Open can be pressed before the cryptography module has started; it is carried out once it has.
  let pendingOpen = null;
  const open = (id) => {
    if (currentSession()?.id === id) navigate("vault");
    else if (views.unlock) views.unlock.open(id);
    else pendingOpen = id;
  };
  views.vaults = initVaultsView({ store, onOpen: open });
  startRouter({
    defaultView: "vaults",
    onChange: (name) => {
      if (name === "vaults") views.vaults.refresh();
      else if (name === "vault") views.vault?.show();
      else if (name === "unlock") views.unlock?.ensureTarget();
      else if (name === "create") views.create?.enter();
      if (name !== "contact") views.contact?.leave();
      if (name !== "help") views.help?.leave();
      if (name === "recover") views.recover?.enter();
      views.vault?.syncNav();
    },
  });
  await views.vaults.refresh();

  setState("loading", "Starting the cryptography module…");
  let client;
  try {
    client = await createClient();
  } catch (err) {
    const message = err instanceof ApiError ? err.message : String(err);
    if (err instanceof ApiError && err.code === "integrity_failed") globalThis.foreversafeIntegrity?.report(message);
    setState("failed", message);
    $("failure-message").textContent = message;
    $("reload").addEventListener("click", () => location.reload());
    startScreens(null);
    return;
  }
  const version = await client.call("version");
  showSuite(version);
  setState("ready", "Running in a Web Worker. Nothing leaves this page.");
  startScreens(client);

  $("self-test").addEventListener("click", async () => {
    const button = $("self-test");
    button.disabled = true;
    $("self-test-result").textContent = "Running…";
    $("self-test-result").dataset.state = "running";
    try {
      const ms = await selfTest(client);
      $("self-test-result").textContent = `Passed in ${ms} ms.`;
      $("self-test-result").dataset.state = "ok";
      notify.success("Self-test passed", { message: "Keys, signatures and encryption work in this browser." });
    } catch (err) {
      const message = err instanceof ApiError ? `${err.code}: ${err.message}` : String(err);
      $("self-test-result").textContent = `Failed: ${message}`;
      $("self-test-result").dataset.state = "failed";
      notify.error("Self-test failed", { message });
    } finally {
      button.disabled = false;
    }
  });
}

main();
