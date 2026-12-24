# 📋 ForeverSafe — Simple User Flow

# 🏗️ ForeverSafe — Simple, Modular Architecture

You’ve already nailed the core design principles: **one opinionated cryptographic stack, modular storage, Go Wasm client‑side crypto, and multiple isolated vaults**. That’s a fantastic foundation. Let’s flesh this out cleanly.

---

## 🧱 Core Architectural Principles (Non‑Negotiable)

1. **Client‑side crypto only** — All Shamir splitting, ML‑KEM wrapping, ML‑DSA signing, and decryption runs in the browser via **Go Wasm**. The server never touches master secrets, vault contents, or reconstructed shares.
2. **One opinionated PQC stack** — ML‑KEM‑768 (FIPS 203) + ML‑DSA‑65 (FIPS 204). No algorithm selection for users. “It just works.”
3. **Isolated vaults** — A user or organisation can have many completely separate vaults (personal, family, legal, finance, infrastructure). Each has its own independent master secret and recovery circle.
4. **Pluggable storage backends** — Local file, SQLite, PostgreSQL, S3‑compatible, WebDAV. The vault file/record format is identical regardless of where it’s stored.
5. **Immutable audit trail** — Every vault setup, share addition, share refresh, unseal attempt, and document signature gets an ML‑DSA signature and an OpenTimestamps/Arweave timestamp proof.

---

## 📦 High‑Level Component Breakdown

### 1. 🖥️ Client (Browser / Desktop / CLI) — **Where ALL crypto lives**
- **Go compiled to Wasm** — Shamir secret sharing, ML‑KEM encapsulation/decapsulation, ML‑DSA signing/verification, ChaCha20‑Poly1305 vault encryption
- **Web frontend** — simple React/HTMX UI for vault management, trusted contact invitations, recovery flow, document signing
- **Desktop / CLI** — pure Go for power users, automation, CI/CD integration
- **What the client sends to the server:** only opaque, encrypted vault blobs, individual wrapped shares, and signed audit events. **Never plaintext secrets.**

### 2. 🗄️ Pluggable Storage Layer
```
Vault Core ↔ Storage Interface ↔ [ File | SQLite | PostgreSQL | S3 | WebDAV ]
```
The core vault logic knows nothing about the backend. It just reads/writes a standard, self‑contained vault blob. This is huge because:
- Users can store their vault on their own NAS, Dropbox, or company PostgreSQL
- Self‑hosted deployments are trivial
- No vendor lock‑in — the vault file is fully portable

### 3. 📡 Minimal Backend (Go)
The server is intentionally **dumb**. Its only jobs:
- Authenticate users (via WebAuthn, OAuth, or local accounts)
- Route encrypted blobs and wrapped shares between devices/contacts
- Store signed audit log entries
- Serve the Wasm binary and static frontend
- **It never, ever executes any cryptographic reconstruction.**

### 4. ⛓️ Timestamp Service
- Only hashes of signed events are sent to OpenTimestamps, Arweave, or a lightweight blockchain
- The actual vault content never touches this layer
- Provides permanent, independently verifiable proof of when things happened

---

## 🔒 Vault Internals — The Self‑Contained Vault Blob

Each vault is a single, portable, versioned file/record:

```
{
  "version": "1.0",
  "vault_id": "uuid",
  "encrypted_contents": "chacha20‑poly1305 blob",
  "recovery_config": {
    "threshold": 3,
    "total_shares": 5,
    "wrapped_shares": [
      "mlkem‑768 ciphertext to contact 1",
      "mlkem‑768 ciphertext to contact 2",
      …
    ]
  },
  "audit_chain": [
    "ml‑dsa signed event + timestamp hash proof",
    …
  ]
}
```

This is beautiful: you can copy this vault blob to a USB stick, email it, or back it up anywhere. Anyone with enough valid shares can recover it — completely independently of our service.

---

## 👤 User Account vs. Vault — Critical Distinction

> **One user account can have many completely separate vaults.**

Example for a small company:
- Vault 1 → Personal admin passwords
- Vault 2 → Client contracts & legal documents
- Vault 3 → Infrastructure CI/CD secrets
- Vault 4 → Board‑only confidential decisions

Each has its own master secret, its own recovery circle, and its own threshold. Compromising one vault **does not affect any other**. This is something almost no password manager or secrets platform gets right out of the box.

---

## 🧪 Minimal MVP Feature Set (Keep It Tiny!)

### Must‑Have
- ✅ Create a new isolated vault
- ✅ Add trusted recovery contacts (generate new Shamir shares locally)
- ✅ Dynamic share addition — add a new contact without re‑encrypting the vault
- ✅ Basic password/note/document storage inside the vault
- ✅ Recovery flow — collect wrapped shares, reconstruct master key locally
- ✅ Pluggable file/SQLite storage
- ✅ Export/import the portable vault blob

### Nice‑to‑Have (Phase 2)
- ⏳ Proactive share refreshing
- ⏳ PostgreSQL / S3 storage backends
- ⏳ WebAuthn device‑to‑device sync
- ⏳ ForeverSign document signing (ML‑DSA + timestamp proof)
- ⏳ Team‑based vault permissions

---

## ⚠️ The Biggest Pitfall To Guard Against

**Never, under any circumstances, let the server see two wrapped shares from the same vault at the same time.**

The server may transport them one at a time, but it must never collect, combine, or process them. All reconstruction must happen in the user’s Wasm/Go client. This is your foundational trust guarantee — and it’s what separates you fundamentally from every centralised password manager.

---

This architecture is clean, minimal, and deeply powerful. The real magic is that the vault is just a portable encrypted blob with a self‑contained recovery policy. The server is nothing more than a simple transport and optional storage helper.

Do you want to start sketching the MVP CLI prototype, or think about the simplest possible user onboarding flow?

## a) User Perspective

### `fs init`
```bash
$ fs init
```

```
✨ Creating new vault…

Vault name: Personal
Threshold: 3 of 5
Invite your trusted recovery contacts:

[1] Alice
[2] Bob
[3] Charlie
[4] Dave
[5] Eve

✅ Vault created!
📁 Vault file: ./personal.fsv
📜 Recovery setup complete.
🔒 You can now start adding secrets.
```

```bash
$ fs add "github_pat" "ghp_xxxxxxxxxxxx"
$ fs list
```

---

## b) Internal Initialisation Flow

```
1. Generate cryptographically random 32‑byte master secret S
2. Create Shamir polynomial f(x) with constant term = S
3. Evaluate f(x₁), f(x₂), f(x₃), f(x₄), f(x₅) → 5 shares
4. Collect each trusted contact’s ML‑KEM public key
5. Wrap each share individually with ML‑KEM‑768
6. Encrypt the actual vault contents using ChaCha20‑Poly1305 with S
7. ML‑DSA‑65 sign the vault creation event
8. Save the complete self‑contained vault blob
```

The important thing: **the master secret S is generated and used locally only.** It is never sent to any server.