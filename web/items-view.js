// The items of the open vault: list, add, replace, view and download. Secret values
// are fetched from the worker only when needed, are not put in the page until the
// person reveals them, and are dropped again when the panel closes.

import { $, download, el, formatBytes, readFile, setFieldError } from "/dom.js";
import { describeError } from "/messages.js";
import { currentSession, pendingSave } from "/session.js";
import { notify } from "/notify.js";
import { confirm } from "/wds/wds.js";

const KIND_LABEL = { password: "Password", note: "Note", document: "Document" };

export function initItemsView({ client, persist }) {
  let editing = null; // the item being replaced, or null when adding
  let viewing = null; // { name, kind, mime, data } while the view panel is open
  let selected = "";
  let selectedSession = null;
  let formCompartment = "";
  let renamingItem = null;
  let movingItem = null;
  let renamingCompartment = false;
  let generatedCompartmentKey = null;
  let importedEnrolmentRequest = null;
  let hostedAccount = null;

  const items = () => (currentSession()?.items ?? []).filter((it) => it.compartmentId === selected);

  // ---- list ----
  function render() {
    const s = currentSession();
    const compartments = s?.compartments ?? [];
    const itemLayout = Boolean(s?.itemLayout);
    $("add-item").disabled = itemLayout;
    $("compartment-create").disabled = itemLayout;
    $("compartment-rename").disabled = itemLayout;
    $("compartment-access").disabled = itemLayout;
    if (itemLayout) {
      $("items-empty").hidden = false;
      $("items-table").hidden = true;
      const description = $("items-empty").querySelector(".wds-empty-state-description");
      if (description) description.textContent = "This vault uses the v3 item layout. The local browser and desktop clients do not support item editing yet; open a v1/v2 vault or use a compatible client.";
    }
    if (selectedSession !== s?.session) { selectedSession = s?.session; selected = ""; }
    if (!compartments.some((c) => c.id === selected)) selected = compartments[0]?.id ?? "";
    $("compartment-filter").replaceChildren(...compartments.map((c) => el("option", { value: c.id, textContent: c.name })));
    $("compartment-filter").value = selected;
    $("compartment-rename").disabled = !selected;
    const current = compartments.find((c) => c.id === selected);
    $("compartment-access").disabled = !current?.private;
    $("compartment-create").hidden = Boolean(s?.scoped);
    $("compartment-rename").hidden = Boolean(s?.scoped);
    $("compartment-access").hidden = Boolean(s?.scoped);
    const list = items();
    $("items-empty").hidden = list.length > 0;
    $("items-table").hidden = list.length === 0;
    $("item-rows").replaceChildren(...list.map((it) => {
      const name = el("button", { type: "button", className: "wds-btn wds-btn--ghost wds-btn--sm", textContent: it.name });
      name.addEventListener("click", () => openView(it.name));
      const menu = el("wds-menu-button", { label: `Actions for ${it.name}` });
      const ownerCompartment = s?.compartments?.find((c) => c.id === it.compartmentId);
      const menuItems = s?.scoped
        ? [["View", "view"], ["Replace…", "replace"], ["Remove…", "remove"]]
        : ownerCompartment?.private
          ? [["View", "view"], ["Replace…", "replace"], ["Rename…", "rename"], ["Remove…", "remove"]]
          : [["View", "view"], ["Replace…", "replace"], ["Rename…", "rename"], ["Remove…", "remove"], ["Move…", "move"]];
      for (const [label, value] of menuItems) {
        const item = el("wds-menu-item", { textContent: label });
        item.setAttribute("value", value);
        if (value === "remove") item.setAttribute("danger", "");
        menu.append(item);
      }
      menu.addEventListener("wds-select", (e) => {
        if (e.detail.value === "view") openView(it.name);
        else if (e.detail.value === "replace") openForm(it);
        else if (e.detail.value === "rename") openRename(it);
        else if (e.detail.value === "move") openMove(it);
        else if (e.detail.value === "remove") removeItem(it);
      });
      const row = el("tr", {},
        el("td", {}, name),
        el("td", {}, el("span", { className: "wds-badge wds-badge--neutral", textContent: KIND_LABEL[it.kind] ?? it.kind })),
        el("td", { textContent: new Date(it.modified * 1000).toLocaleString() }),
        el("td", { className: "wds-table-actions-col" }, menu));
      row.dataset.itemName = it.name;
      return row;
    }));
  }

  $("compartment-filter").addEventListener("change", () => { selected = $("compartment-filter").value; render(); });
  function openCompartment(rename) {
    renamingCompartment = rename;
    const current = currentSession()?.compartments.find((c) => c.id === selected);
    $("compartment-drawer").setAttribute("heading", rename ? "Rename compartment" : "New compartment");
    $("compartment-name").value = rename ? current?.name ?? "" : "";
    $("compartment-private-field").hidden = rename;
    $("compartment-private-note").hidden = rename;
    $("compartment-private").checked = false;
    $("compartment-error").hidden = true;
    $("compartment-submit").disabled = false;
    $("compartment-drawer").open();
    $("compartment-name").focus();
  }
  $("compartment-create").addEventListener("click", () => openCompartment(false));
  $("compartment-rename").addEventListener("click", () => openCompartment(true));
  $("compartment-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const s = currentSession();
    if (!s) return;
    const name = $("compartment-name").value.trim();
    if (!name) {
      $("compartment-error").textContent = "Enter a compartment name.";
      $("compartment-error").hidden = false;
      return;
    }
    $("compartment-submit").disabled = true;
    try {
      const method = renamingCompartment ? "renameCompartment" : "createCompartment";
      const options = { session: s.session, compartmentId: selected, name };
      if (!renamingCompartment) options.private = $("compartment-private").checked;
      const result = await client.call(method, options);
      s.compartments = result.compartments;
      s.items = result.items;
      if (!renamingCompartment) selected = result.compartments[result.compartments.length - 1].id;
      const saved = await persist(result.vault);
      $("compartment-drawer").close();
      if (saved) notify.success(renamingCompartment ? "Compartment renamed" : "Compartment created");
      else notify.warning("The compartment change was not saved", { message: pendingSave().reason });
    } catch (err) {
      $("compartment-error").textContent = describeError(err);
      $("compartment-error").hidden = false;
      $("compartment-submit").disabled = false;
    } finally { render(); }
  });

  async function renderPrivateRecipients() {
    const s = currentSession();
    if (!s || !selected) return;
    const result = await client.call("listPrivateRecipients", { session: s.session, compartmentId: selected });
    $("private-recipient-rows").replaceChildren(...result.recipients.map((r) => {
      const exportBundle = el("button", { type: "button", className: "wds-btn wds-btn--secondary-ghost wds-btn--sm", textContent: "Export bundle" });
      exportBundle.addEventListener("click", async () => {
        try {
          const exported = await client.call("exportAccessBundle", {
            session: s.session, compartmentId: selected, slotIndex: r.index,
            locator: window.location.origin,
          });
          await download("foreversafe-access-bundle.json", exported.bundle);
          notify.success("Access bundle exported", { message: "Confirm the owner check code through a separate channel." });
        } catch (err) {
          notify.error("Could not export the access bundle", { message: describeError(err) });
        }
      });
      const revoke = el("button", { type: "button", className: "wds-btn wds-btn--danger-ghost wds-btn--sm", textContent: "Revoke" });
      revoke.addEventListener("click", async () => {
        const ok = await confirm({
          title: "Revoke this compartment key?",
          message: "The compartment DEK and record are rotated. This key will not open the new record, but old vault copies and already copied items remain accessible.",
          confirmLabel: "Revoke key",
          danger: true,
        });
        if (!ok) return;
        try {
          const changed = await client.call("revokePrivateRecipient", {
            session: s.session, compartmentId: selected, slotIndex: r.index, policy: result.policy,
          });
          s.items = (await client.call("listItems", { session: s.session })).items;
          const saved = await persist(changed.vault);
          await renderPrivateRecipients();
          if (saved) notify.success("Compartment key revoked");
          else notify.warning("Revocation was applied but not saved", { message: pendingSave().reason });
        } catch (err) {
          notify.error("Could not revoke the compartment key", { message: describeError(err) });
        }
      });
      return el("tr", {},
        el("td", { textContent: String(r.index) }),
        el("td", { textContent: r.fingerprint }),
        el("td", { className: "wds-table-actions-col" }, exportBundle, revoke));
    }));
  }

  $("compartment-access").addEventListener("click", async () => {
    generatedCompartmentKey = null;
    $("private-key-result").hidden = true;
    $("private-key-error").hidden = true;
    $("private-key-passphrase").value = "";
    await renderPrivateRecipients();
    $("private-access-drawer").open();
  });

  $("private-key-generate").addEventListener("click", async () => {
    const passphrase = $("private-key-passphrase").value;
    if (passphrase.length < 12) {
      $("private-key-error").textContent = "Use at least 12 characters for the compartment key passphrase.";
      $("private-key-error").hidden = false;
      return;
    }
    try {
      const key = await client.call("generateCompartmentKey", { passphrase });
      generatedCompartmentKey = key;
      $("private-kem-public").value = key.kemPublic;
      $("private-sig-public").value = key.sigPublic;
      $("private-key-fingerprint").textContent = key.fingerprint;
      $("private-key-result").hidden = false;
      $("private-key-error").hidden = true;
      $("private-request-name").value = "";
    } catch (err) {
      $("private-key-error").textContent = describeError(err);
      $("private-key-error").hidden = false;
    }
  });

  $("private-key-download").addEventListener("click", async () => {
    if (!generatedCompartmentKey) return;
    try {
      await download("private-compartment.key", generatedCompartmentKey.keyFile);
    } catch (err) {
      notify.error("Could not download the compartment key file", { message: describeError(err) });
    }
  });

  $("private-request-export").addEventListener("click", async () => {
    if (!generatedCompartmentKey) return;
    const name = $("private-request-name").value.trim();
    const passphrase = $("private-key-passphrase").value;
    if (!name) {
      $("private-key-error").textContent = "Give the compartment key a proposed name.";
      $("private-key-error").hidden = false;
      return;
    }
    if (passphrase.length < 12) {
      $("private-key-error").textContent = "Enter the compartment key passphrase again.";
      $("private-key-error").hidden = false;
      return;
    }
    try {
      const result = await client.call("exportEnrolmentRequest", {
        keyFile: generatedCompartmentKey.keyFile,
        passphrase,
        name,
      });
      const request = new TextDecoder().decode(result.request);
      $("private-request-data").value = request;
      $("private-request-result").hidden = false;
      $("private-key-error").hidden = true;
    } catch (err) {
      $("private-key-error").textContent = describeError(err);
      $("private-key-error").hidden = false;
    }
  });

  $("private-request-import-parse").addEventListener("click", async () => {
    try {
      const request = $("private-request-import").value.trim();
      if (!request) throw new Error("Paste an enrolment request.");
      importedEnrolmentRequest = await client.call("parseEnrolmentRequest", { request });
      $("private-request-import-fingerprint").textContent = importedEnrolmentRequest.fingerprint;
      $("private-request-final-name").value = importedEnrolmentRequest.proposedName;
      $("private-request-import-result").hidden = false;
      $("private-request-import-error").hidden = true;
    } catch (err) {
      importedEnrolmentRequest = null;
      $("private-request-import-result").hidden = true;
      $("private-request-import-error").textContent = describeError(err);
      $("private-request-import-error").hidden = false;
    }
  });

  async function hostedRequest(path, options = {}) {
    const response = await fetch(path, {
      ...options,
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Foreversafe-Step-Up": "true", ...(options.headers ?? {}) },
    });
    let body = null;
    try { body = await response.json(); } catch {}
    if (!response.ok) {
      throw new Error(body?.detail || body?.title || `Hosted request failed (${response.status})`);
    }
    return body;
  }

  $("private-account-lookup").addEventListener("click", async () => {
    const handle = $("private-account-handle").value.trim();
    if (!handle) {
      $("private-account-error").textContent = "Enter an exact email or handle.";
      $("private-account-error").hidden = false;
      return;
    }
    try {
      hostedAccount = await hostedRequest("/api/v1/account-lookups", {
        method: "POST",
        body: JSON.stringify({ handle }),
      });
      $("private-account-name").textContent = hostedAccount.displayName;
      $("private-account-id").textContent = hostedAccount.accountId;
      $("private-account-result").hidden = false;
      $("private-account-error").hidden = true;
    } catch (err) {
      hostedAccount = null;
      $("private-account-result").hidden = true;
      $("private-account-error").textContent = err.message;
      $("private-account-error").hidden = false;
    }
  });

  $("private-account-add").addEventListener("click", async () => {
    if (!hostedAccount) return;
    if (!$("private-account-confirmed").checked) {
      $("private-account-error").textContent = "Confirm that the account and key are separate.";
      $("private-account-error").hidden = false;
      return;
    }
    const s = currentSession();
    try {
      await hostedRequest(`/api/v1/vaults/${encodeURIComponent(s.id)}/compartments/${encodeURIComponent(selected)}/collaborators/${encodeURIComponent(hostedAccount.accountId)}`, {
        method: "PUT",
        headers: { "Idempotency-Key": crypto.randomUUID() },
      });
      notify.success("Hosted relationship added", { message: "This grants service access only; no key possession is verified." });
      $("private-account-confirmed").checked = false;
      $("private-account-error").hidden = true;
    } catch (err) {
      $("private-account-error").textContent = err.message;
      $("private-account-error").hidden = false;
    }
  });

  $("private-account-remove").addEventListener("click", async () => {
    if (!hostedAccount) return;
    const ok = await confirm({
      title: "Remove this hosted relationship?",
      message: "This denies service access immediately. It does not revoke the compartment key or erase old copies.",
      confirmLabel: "Remove relationship",
      danger: true,
    });
    if (!ok) return;
    const s = currentSession();
    try {
      await hostedRequest(`/api/v1/vaults/${encodeURIComponent(s.id)}/compartments/${encodeURIComponent(selected)}/collaborators/${encodeURIComponent(hostedAccount.accountId)}`, {
        method: "DELETE",
        headers: { "Idempotency-Key": crypto.randomUUID() },
      });
      notify.success("Hosted relationship removed", { message: "Revoke and rotate the compartment key separately to protect future writes." });
      hostedAccount = null;
      $("private-account-confirmed").checked = false;
      $("private-account-result").hidden = true;
      $("private-account-error").hidden = true;
    } catch (err) {
      $("private-account-error").textContent = err.message;
      $("private-account-error").hidden = false;
    }
  });

  $("owner-compromise-submit").addEventListener("click", async () => {
    const s = currentSession();
    if (!s) return;
    const passphrase = $("owner-compromise-passphrase").value;
    if (passphrase.length < 12) {
      $("owner-compromise-error").textContent = "Use a new passphrase of at least 12 characters.";
      $("owner-compromise-error").hidden = false;
      return;
    }
    const removed = $("owner-compromise-removed").value.split(",").map((name) => name.trim()).filter(Boolean);
    const threshold = Number.parseInt($("owner-compromise-threshold").value, 10);
    const ok = await confirm({
      title: "Replace the owner key and rotate everything?",
      message: "This replaces the vault secret and owner key and rotates every private compartment. Download and safely store the new owner key file. Old copies remain exposed.",
      confirmLabel: "Replace and rotate",
      danger: true,
    });
    if (!ok) return;
    try {
      const result = await client.call("fullOwnerCompromiseRotation", {
        session: s.session, passphrase, removed, threshold,
      });
      await download("foreversafe-owner.key", result.ownerKeyFile);
      s.items = (await client.call("listItems", { session: s.session })).items;
      const saved = await persist(result.vault);
      $("owner-compromise-passphrase").value = "";
      $("owner-compromise-error").hidden = true;
      if (saved) notify.success("Owner key and compartment DEKs replaced");
      else notify.warning("Rotation succeeded but not saved", { message: pendingSave().reason });
    } catch (err) {
      $("owner-compromise-error").textContent = describeError(err);
      $("owner-compromise-error").hidden = false;
    }
  });

  $("private-request-enroll").addEventListener("click", async () => {
    if (!importedEnrolmentRequest) return;
    const s = currentSession();
    const code = $("private-request-check-code").value.trim().toLowerCase();
    const name = $("private-request-final-name").value.trim();
    if (code !== importedEnrolmentRequest.checkCode) {
      $("private-request-import-error").textContent = "The typed check code does not match the request fingerprint.";
      $("private-request-import-error").hidden = false;
      return;
    }
    if (!name) {
      $("private-request-import-error").textContent = "Choose a key name.";
      $("private-request-import-error").hidden = false;
      return;
    }
    if (!$("private-request-confirmed").checked) {
      $("private-request-import-error").textContent = "Confirm that you received the check code through a separate channel.";
      $("private-request-import-error").hidden = false;
      return;
    }
    try {
      const result = await client.call("addPrivateRecipient", {
        session: s.session, compartmentId: selected,
        kemPublic: importedEnrolmentRequest.kemPublic,
        sigPublic: importedEnrolmentRequest.sigPublic,
        name,
      });
      const saved = await persist(result.vault);
      await renderPrivateRecipients();
      $("private-request-import").value = "";
      $("private-request-check-code").value = "";
      $("private-request-confirmed").checked = false;
      importedEnrolmentRequest = null;
      $("private-request-import-result").hidden = true;
      if (saved) notify.success("Companion key enrolled", { message: "Add the relationship separately; the account and key remain independent." });
      else notify.warning("The key was enrolled but not saved", { message: pendingSave().reason });
    } catch (err) {
      $("private-request-import-error").textContent = describeError(err);
      $("private-request-import-error").hidden = false;
    }
  });

  function openMove(it) {
    movingItem = it;
    const targets = currentSession().compartments.filter((c) => c.id !== it.compartmentId);
    if (!targets.length) { notify.info("Create another compartment first"); return; }
    $("item-move-target").replaceChildren(...targets.map((c) => el("option", { value: c.id, textContent: c.name })));
    $("item-move-error").hidden = true;
    $("item-move-submit").disabled = false;
    $("item-move-drawer").open();
  }
  $("item-move-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const s = currentSession();
    if (!s || !movingItem) return;
    $("item-move-submit").disabled = true;
    try {
      const result = await client.call("moveItem", { session: s.session, name: movingItem.name,
        fromCompartmentId: movingItem.compartmentId, toCompartmentId: $("item-move-target").value });
      s.items = result.items;
      const saved = await persist(result.vault);
      $("item-move-drawer").close();
      if (saved) notify.success("Item moved");
      else notify.warning("The item was moved but not saved", { message: pendingSave().reason });
    } catch (err) {
      $("item-move-error").textContent = describeError(err);
      $("item-move-error").hidden = false;
      $("item-move-submit").disabled = false;
    } finally { render(); }
  });

  // ---- add and replace ----
  const kindFields = { password: "field-item-password", note: "field-item-note", document: "field-item-file" };

  function showKind() {
    const kind = $("item-kind").value;
    for (const [k, id] of Object.entries(kindFields)) $(id).hidden = k !== kind;
  }
  $("item-kind").addEventListener("change", showKind);
  $("item-show").addEventListener("change", () => { $("item-password").type = $("item-show").checked ? "text" : "password"; });
  $("item-file").addEventListener("change", () => {
    const file = $("item-file").files[0];
    if (file && !$("item-name").value.trim() && !$("item-name").readOnly) $("item-name").value = file.name;
  });
  for (const id of ["item-name", "item-password", "item-note", "item-file"]) {
    $(id).addEventListener("input", () => setFieldError($(id).closest(".wds-field"), null));
    $(id).addEventListener("change", () => setFieldError($(id).closest(".wds-field"), null));
  }

  function openForm(existing = null) {
    if (currentSession()?.itemLayout) {
      notify.warning("Item editing is not available for this v3 item-layout vault", {
        message: "Use a compatible client or open a v1/v2 vault.",
      });
      return;
    }
    editing = existing;
    formCompartment = existing?.compartmentId ?? selected;
    $("item-form").reset();
    $("item-password").type = "password";
    for (const f of ["field-item-name", "field-item-password", "field-item-note", "field-item-file"]) setFieldError($(f), null);
    $("item-form-error").hidden = true;
    $("item-form-drawer").setAttribute("heading", existing ? `Replace “${existing.name}”` : "Add item");
    $("item-replace-note").hidden = !existing;
    $("item-name").value = existing?.name ?? "";
    $("item-name").readOnly = Boolean(existing);
    $("item-kind").value = existing?.kind ?? "password";
    $("item-submit").disabled = false;
    showKind();
    $("item-form-drawer").open();
    ($(existing ? "item-password" : "item-name")).focus();
  }

  $("add-item").addEventListener("click", () => openForm());

  $("item-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const s = currentSession();
    if (!s) return;
    $("item-form-error").hidden = true;
    const kind = $("item-kind").value;
    const name = $("item-name").value.trim();

    let first = null;
    const fail = (id, message) => { setFieldError($(id), message); first ??= id; };
    if (!name) fail("field-item-name", "Give the item a name.");
    let value;
    if (kind === "password") {
      value = $("item-password").value;
      if (!value) fail("field-item-password", "Enter the secret to store.");
    } else if (kind === "note") {
      value = $("item-note").value;
    } else {
      const file = $("item-file").files[0];
      if (!file) fail("field-item-file", "Choose a file to store.");
      else value = { bytes: await readFile(file), mime: file.type };
    }
    if (first) { $(first).querySelector("input, textarea, select")?.focus(); return; }

    $("item-submit").disabled = true;
    const isFile = kind === "document";
    const options = { session: s.session, compartmentId: formCompartment, name, kind, value: isFile ? value.bytes : value, replace: Boolean(editing) };
    if (isFile && value.mime) options.mime = value.mime;
    // The secret leaves the form before the (asynchronous) save starts.
    $("item-password").value = "";
    $("item-note").value = "";
    $("item-file").value = "";
    try {
      let result;
      if (s.scoped) {
        result = await client.call("putScopedItem", {
          session: s.session, name, kind, value: isFile ? value.bytes : value,
          replace: Boolean(editing), mime: isFile ? value.mime : undefined,
        }, isFile ? { transfer: [options.value.buffer] } : {});
        const listed = await client.call("listScopedItems", { session: s.session });
        s.items = listed.items.map((it) => ({ ...it, compartmentId: s.compartments[0].id }));
      } else {
        result = await client.call("putItem", options, isFile ? { transfer: [options.value.buffer] } : {});
        s.items = result.items;
      }
      const saved = await persist(result.vault);
      $("item-form-drawer").close();
      if (saved) notify.success(editing ? "Item replaced" : "Item added");
      else notify.warning("The item was applied but not saved in this browser", { message: pendingSave().reason });
    } catch (err) {
      $("item-form-error").textContent = describeError(err);
      $("item-form-error").hidden = false;
      $("item-submit").disabled = false;
    } finally {
      render();
    }
  });

  // ---- view ----
  async function openView(name) {
    const s = currentSession();
    const summary = items().find((i) => i.name === name);
    if (!s || !summary) return;
    try {
      const got = s.scoped
        ? await client.call("getScopedItem", { session: s.session, name })
        : await client.call("getItem", { session: s.session, compartmentId: summary.compartmentId, name });
      closeViewContents();
      viewing = { name, compartmentId: summary.compartmentId, kind: got.kind, mime: got.mime, data: got.data };
      $("item-view-drawer").setAttribute("heading", name);
      $("view-kind").textContent = KIND_LABEL[got.kind] ?? got.kind;
      $("view-modified").textContent = new Date(summary.modified * 1000).toLocaleString();
      $("view-type-row").hidden = $("view-size-row").hidden = got.kind !== "document";
      $("view-type").textContent = got.mime || "unknown";
      $("view-size").textContent = formatBytes(got.data.length);
      $("view-password").hidden = got.kind !== "password";
      $("view-note").hidden = got.kind !== "note";
      $("view-document").hidden = got.kind !== "document";
      if (got.kind === "password") {
        const secret = $("view-secret");
        secret.removeAttribute("revealed");
        secret.value = new TextDecoder().decode(got.data); // a property: the markup never holds it
      }
      $("view-note-text").hidden = true;
      $("view-note-text").textContent = "";
      $("view-note-toggle").textContent = "Show note";
      $("item-view-drawer").open();
    } catch (err) {
      notify.error("Could not open the item", { message: describeError(err) });
    }
  }

  /** Forgets everything the view panel was showing. */
  function closeViewContents() {
    if (viewing) viewing.data.fill(0);
    viewing = null;
    const secret = $("view-secret");
    secret.removeAttribute("revealed");
    secret.value = "";
    $("view-note-text").textContent = "";
    $("view-note-text").hidden = true;
  }
  $("item-view-drawer").addEventListener("wds-close", closeViewContents);

  $("view-note-toggle").addEventListener("click", () => {
    const text = $("view-note-text");
    if (text.hidden && viewing) {
      text.textContent = new TextDecoder().decode(viewing.data);
      text.hidden = false;
      $("view-note-toggle").textContent = "Hide note";
    } else {
      text.textContent = "";
      text.hidden = true;
      $("view-note-toggle").textContent = "Show note";
    }
  });

  async function copy() {
    if (!viewing) return;
    try {
      await navigator.clipboard.writeText(new TextDecoder().decode(viewing.data));
      notify.success("Copied", { message: "The clipboard may keep it until you copy something else." });
    } catch {
      notify.error("Could not copy to the clipboard");
    }
  }
  $("view-copy").addEventListener("click", copy);
  $("view-note-copy").addEventListener("click", copy);
  $("view-download").addEventListener("click", async () => {
    if (!viewing) return;
    try { await download(viewing.name, viewing.data); }
    catch (err) { notify.error("Could not save the item", { message: describeError(err) }); }
  });
  $("view-replace").addEventListener("click", () => {
    const it = items().find((i) => i.name === viewing?.name);
    $("item-view-drawer").close();
    if (it) openForm(it);
  });

  // ---- rename and remove ----
  function openRename(it) {
    renamingItem = it;
    $("rename-old").value = it.name;
    $("rename-new").value = it.name;
    $("rename-error").hidden = true;
    setFieldError($("field-rename-new"), null);
    $("rename-submit").disabled = false;
    $("item-rename-drawer").open();
    $("rename-new").focus();
  }
  $("rename-new").addEventListener("input", () => setFieldError($("field-rename-new"), null));

  $("rename-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const s = currentSession();
    if (!s) return;
    const oldName = $("rename-old").value;
    const newName = $("rename-new").value.trim();
    if (!newName) {
      setFieldError($("field-rename-new"), "Enter a new name.");
      $("rename-new").focus();
      return;
    }
    $("rename-submit").disabled = true;
    $("rename-error").hidden = true;
    try {
      const result = await client.call("renameItem", { session: s.session, compartmentId: renamingItem.compartmentId, oldName, newName });
      s.items = result.items;
      const saved = await persist(result.vault);
      $("item-rename-drawer").close();
      if (saved) notify.success("Item renamed", { message: `${oldName} is now ${newName}.` });
      else notify.warning("The item was renamed but not saved in this browser", { message: pendingSave().reason });
    } catch (err) {
      $("rename-error").textContent = describeError(err);
      $("rename-error").hidden = false;
      $("rename-submit").disabled = false;
    } finally {
      render();
    }
  });

  async function removeItem(it) {
    const s = currentSession();
    if (!s) return;
    if (!(await confirm({
      title: `Remove “${it.name}”?`,
      message: "The item is removed from the next saved vault, but older vault files and downloads may still contain it.",
      confirmLabel: "Remove item",
      danger: true,
    }))) return;
    try {
      let result;
      if (s.scoped) {
        result = await client.call("removeScopedItem", { session: s.session, name: it.name });
        const listed = await client.call("listScopedItems", { session: s.session });
        s.items = listed.items.map((item) => ({ ...item, compartmentId: s.compartments[0].id }));
      } else {
        result = await client.call("removeItem", { session: s.session, compartmentId: it.compartmentId, name: it.name });
        s.items = result.items;
      }
      const saved = await persist(result.vault);
      if (saved) notify.success("Item removed");
      else notify.warning("The item was removed but not saved in this browser", { message: pendingSave().reason });
    } catch (err) {
      notify.error("Could not remove the item", { message: describeError(err) });
    } finally {
      render();
    }
  }

  return { render };
}
