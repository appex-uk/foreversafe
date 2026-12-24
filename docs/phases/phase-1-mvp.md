# Phase 1: MVP and open compartments

> **Archived phase.** Complete except the carried-over tasks below, which continue in [spec.md](../spec.md). This file is a
> record: do not plan new work here. The phase index is in [spec.md](../spec.md#phases).

Task IDs: TASK-001 to TASK-037. Phase 2 follows in [phase-2-private-compartments.md](phase-2-private-compartments.md).

Source idea: [simple.md](../../simple.md). `simple.md` is background only.

## Objective

A post-quantum, client-side-encrypted vault for secrets and documents. A vault is a single portable file whose
master key may optionally be split with Shamir secret sharing among trusted recovery contacts. Each share is wrapped to its
contact with ML-KEM-768, and every vault event is signed with ML-DSA-65. Any group of `k` contacts can recover the
vault with no dependency on any server.

## Scope

### In scope (MVP: CLI + Wasm client + minimal server/web)

- Go CLI `fs` (`init`, `add`, `list`, `get`, `invite`/`add-contact`, `recover`, `export`, `import`).
- Vault format v1: versioned, self-contained, storage-independent.
- Crypto core as a pure Go library with no I/O, so it can later compile to Wasm unchanged.
- Go Wasm build of the crypto core and vault operations, driven by a simple web frontend.
- Minimal single-user Go server that only serves the static web app and Wasm binary from a local deployment. It stores nothing and never sees secrets or shares.
- Browser storage backend (IndexedDB) for the web client; vault export/import as `.fsv` files.
- Share exchange between owner and contacts is out-of-band in the MVP (files, copy/paste, QR); no server relay.
- Local-file storage behind a `Storage` interface, with an in-memory second implementation proving it.
- Signed, hash-chained audit log inside the vault.
- Dynamic addition of a recovery contact without re-encrypting vault contents.
- Many independent vaults per user (a vault is a file; nothing is shared between vaults).

### Out of scope for MVP (later phases)

- IdP/OIDC integration, WebAuthn device sync, multi-user accounts, team permissions.
- Network-hosted vaults, server-side persistence and relay, PostgreSQL / S3 / WebDAV backends.
- Authenticated key exchange (AKE) for contact identity and recovery requests (see Q-7, to be designed by the owner).
- Proactive share refresh, ForeverSign document signing.
- External timestamping (OpenTimestamps/Arweave). The audit format reserves a field for it. Until then audit times come from the client clock, assumed synchronised.
- Algorithm agility. One fixed suite, no user choice.

## Context and constraints

- Sibling reference projects, all `go 1.27`, standard library only (ForeverSafe additionally uses `x/crypto`):
  - [shamir](../../../shamir): package `shamir` with `Split(secret, n, k)` and `Combine(shares)`. It is copied into
    this repo as `internal/shamir` (with its tests). It has **no integrity** and no way to extend an existing
    polynomial, which is why adding a contact re-splits (Q-3).
  - [mlkem](../../../mlkem) and [mldsa](../../../mldsa): demo scaffolding only, not dependencies. ForeverSafe uses stdlib
    `crypto/mlkem` (ML-KEM-768) and `crypto/mldsa` (ML-DSA-65) directly.
- Web frontend: plain HTML + JS + Go Wasm, built on the user's Web Design System (vendored `wds/` from
  `/Users/vanilla/git/appexuk/wds`, tokens only, `WDS.confirm()` for destructive actions, `<wds-resource-panel>`
  for vault detail, `toast.*` for notifications). Do not fork the vendored files.
- Crypto suite: ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204), Shamir over GF(2^8), XChaCha20-Poly1305 for vault contents (the only non-stdlib dependency is `golang.org/x/crypto`).
- Trust rules:
  - The master secret `S` and plaintext exist only in client memory.
  - The MVP server serves static files only. Future servers see only opaque blobs, one wrapped share at a time, and signed events.
- The crypto core must be deterministic-testable (inject the random source) and free of file/network access.
- Not audited. Documentation must say so.

## Assumptions (change in Decisions if wrong)

- A-1: The owner key file and all private keys at rest are encrypted with a key derived by Argon2id from a passphrase (Q-10).
- A-2: Each recovery contact owns an ML-KEM-768 keypair (key file via `fs keygen`) and hands the owner the public key out of band. Contacts have no signing key in v1.
- A-3: The owner holds one key file with an ML-KEM-768 key (opens the vault by unwrapping `S`) and an ML-DSA-65 key (signs audit events).
- A-4: Vault encoding is JSON with unpadded base64url binary fields; authenticated bytes use length-prefixed `enc(...)`, not JSON canonicalisation. Extension is `.fsv`. See [format.md](.././format.md).

## Acceptance criteria (project level)

- [ ] `init` creates a vault with an `n`-of-`k` recovery circle and writes a valid `.fsv` file.
- [ ] Secrets can be added, listed and read back, and the file never contains plaintext.
- [ ] `k` contacts' unwrapped shares recover the vault; `k-1` do not; tampered shares are detected.
- [ ] A new contact can be added without re-encrypting the contents (shares are reissued).
- [ ] Create, add and recover work in a browser through the Wasm client served by the local server, with vaults kept in IndexedDB (TASK-019 to TASK-026).
- [ ] The audit chain verifies; reordering, deleting or editing an event is detected.
- [ ] A vault moves between storage backends and stays byte-identical.
- [ ] `go test ./...` and `go vet ./...` pass; the crypto core compiles with `GOOS=js GOARCH=wasm`.

## Proposed layout

```
foreversafe/
  cmd/fs/                   thin main, CLI wiring
  cmd/foreversafe-server/   static host for the web app and Wasm
  cmd/foreversafe-wasm/     Wasm entry point (syscall/js bindings)
  internal/shamir/          copied from ../shamir
  internal/crypto/          KEM wrap/unwrap, AEAD, key-file KDF, signing (pure, no I/O)
  internal/vault/           vault model, format v1, operations, audit chain
  internal/storage/         Storage interface; file, memory; storagetest contract suite
  web/                      index.html, app JS, vendored wds/, IndexedDB adapter
  docs/spec.md  docs/format.md  docs/threat-model.md
```

## Work breakdown structure

### TASK-001: Resolve open design questions and freeze format v1
- **Status:** complete
- **Depends on:** none
- **Purpose:** The idea leaves protocol gaps (Q-1..Q-12). Close them before code so the format does not churn.
- **Deliverables:** Updated Decisions in this file; [format.md](.././format.md) (vault format v1); [threat-model.md](.././threat-model.md).
- **Acceptance criteria:**
  - [x] All design questions are answered or explicitly deferred (only Q-7 deferred, Q-9 open, both non-blocking).
  - [x] `docs/format.md` defines every field, encoding, domain-separation label, and AAD.
  - [x] `docs/threat-model.md` lists adversaries (static server, single malicious contact, `k` colluding contacts, stolen vault file, stolen key file, lost key file, lost contact, browser storage eviction) and outcomes.
- **Verification:** Review with the user (done).
- **Evidence:** `docs/format.md` and `docs/threat-model.md` written (25 threats, 6 guarantees). Stdlib `crypto/hpke` with `MLKEM768` + `HKDFSHA256` + `ChaCha20Poly1305` was run: round trip OK (1137-byte sealed 33-byte share), wrong `info` rejected, `GOOS=js GOARCH=wasm go build` OK.
- **Notes:** Reviewed and approved by the user on 2026-12-11. No code in this task.

### TASK-002: Crypto core: share wrapping and vault AEAD
- **Status:** complete
- **Depends on:** TASK-001
- **Purpose:** The smallest end-to-end secure primitive: split, wrap, unwrap, combine, decrypt.
- **Deliverables:** `internal/shamir` (copied from `../shamir` with tests); `internal/crypto` implementing format.md sections 3, 4 (wrapping), 5, 7 and 8 (share return): HPKE `WrapShare`/`UnwrapShare`/`WrapOwner`, `SealContent`/`OpenContent`, key-file `Protect`/`Unprotect`; tests.
- **Acceptance criteria:**
  - [x] Round trip with `k` of `n` shares recovers `S` and decrypts.
  - [x] `k-1` shares, a wrong share, or a tampered wrapped share all fail with a distinct error.
  - [x] Wrapped shares are authenticated and bound to vault id, contact and share index.
  - [x] A passphrase-protected key file round-trips; wrong passphrase and tampering fail; Argon2id parameters are stored in the file header.
  - [x] Package has no `os`/`net` imports; builds for `js/wasm`.
- **Verification:** `go test ./...`, `go vet ./...`, `GOOS=js GOARCH=wasm go build ./internal/crypto`
- **Evidence:** `go vet ./...` clean; `go test -race -count=1 ./...` passed (crypto, shamir, strictjson). `GOOS=js GOARCH=wasm go build ./internal/...` OK, and the same tests passed under Node (`go_js_wasm_exec`, run with a minimal environment because the default one exceeds the Wasm argv limit). Tests: all 10 3-of-5 subsets recover and decrypt; `k-1`, wrong, duplicate, short and tampered shares fail with distinct errors; wrapped shares reject a changed vault id, share set, index, threshold, total or contact key; owner wrap and share-return binding; content padding, tamper and limits; key file round trip, wrong passphrase, tampering of every KDF field, floors and ceilings, strict parsing; `TestNoIOImports` forbids `os`/`net`. Argon2id at the default (t=3, 64 MiB, p=4): about 46 ms native, 282 ms in Wasm under Node.
- **Notes:** Also added `internal/strictjson` (rejects duplicate keys, unknown fields, trailing data) for the vault parser. `CombineShares` uses the first `threshold` shares given and cannot identify a bad share, so callers verify by opening the content. Confirmed for format.md: `hpke.PrivateKey.Bytes()` for `MLKEM768` is the 64-byte seed; `crypto/mldsa` signs with a context string; `x/crypto` builds and runs under `js/wasm`.

### TASK-003: Signed hash-chained audit log
- **Status:** complete
- **Depends on:** TASK-001
- **Purpose:** Tamper-evident history of vault events.
- **Deliverables:** `internal/vault/audit.go`, tests.
- **Acceptance criteria:**
  - [x] Each event signs `(prev_hash, type, time, payload)` with ML-DSA-65.
  - [x] Verification fails on edit, deletion, reorder or foreign signer.
  - [x] Event has a reserved optional `time_proof` field.
- **Verification:** `go test ./internal/vault/...`
- **Evidence:** `go vet ./...` clean; `go test -race -count=1 ./...` passed for crypto, shamir, strictjson and vault, and the same tests passed under `js/wasm` in Node. 25 audit subtests cover: valid chain; edits to time, content hash, payload, signature and prev; deletion, reordering and delete-and-renumber; truncated tail; foreign signer; events from another vault; wrong owner key; swapped content; attacker-rebuilt chain; structural rules (first event, duplicate create, unknown type, share-set increments, policy limits); owner replacement (public level flags it unproven, secret-holder level verifies it, wrong secret and forged proof rejected, old key rejected afterwards); rollback and fork detection; `Append` not mutating its input; time proof slot round trip, omitted when empty, excluded from the event hash and signature. Mutation check: removing the time from the signed message made the tests fail.
- **Notes:** `internal/vault/audit.go` exposes `Append`, `ReplaceOwner`, `Verify` (public level, or secret-holder level when `VerifyOptions.Secret` is set), `ChainHead` and `Report.Extends(seen Head)` for the client-side rollback warning (threat T-13); persisting the seen head in the browser is TASK-020. Added `crypto.Dec`, `crypto.OwnerReplacedProof` and `VerifyOwnerReplacedProof`. Decisions beyond format.md: `vault_created` must carry share set 1 and `recovery_reconfigured` must increase it by exactly 1; event time must be non-negative but is not required to be monotonic; payloads are capped at 8 KiB. These are now enforced by the verifier and should be added to format.md section 6 (done in this session).


### TASK-004: Vault model, format v1 and `init`
- **Status:** complete
- **Depends on:** TASK-002, TASK-003
- **Purpose:** Produce a valid `.fsv` file.
- **Deliverables:** `internal/vault` (model, `Parse`/`Marshal`/`Verify`, `Create`, `Open`, `OpenWithSecret`), `internal/storage` (`Storage` interface, atomic `File`), `cmd/fs` with `keygen`, `init` and `verify`, golden files in `internal/vault/testdata`.
- **Acceptance criteria:**
  - [x] Matches `docs/format.md`; a golden-file test pins the format.
  - [x] File contains no plaintext secret; creation is a signed audit event.
- **Verification:** `go test ./...`; run `init` manually.
- **Evidence:** `go vet ./...` clean; `go test -race -count=1 ./...` passed for the CLI, crypto, shamir, storage, strictjson and vault packages; crypto, vault, shamir and strictjson also pass under `js/wasm` in Node. `TestGoldenFormatV1` parses the checked-in `golden.fsv`, re-marshals it byte for byte, verifies the chain, opens it with the golden owner key file, and recovers it from three golden contact key files without the owner key. Other tests: create/open round trip; the file contains none of S, owner seeds, contact seeds, contact public keys or labels; recovery from contacts only; foreign and mixed owner keys rejected; 25 malformed-file cases rejected by `Parse`; file tampering and recovery/audit disagreement detected; creation validation; atomic file storage (no overwrite on `Create`, no temp files left, 0600). Manual run of the built binary: 5 `keygen` + `init` (3 of 5) + `verify` succeeded, a second `init` refused to overwrite.
- **Notes:** Decisions made here: (1) every `init` creates a new owner key file, so vaults stay isolated; default path `VAULT.owner.key`; (2) the owner key file is written first and removed if the vault write fails; the vault is parsed and opened in memory before anything is written; (3) `keygen -o NAME.key` writes the contact key file and `NAME.pub` (unpadded base64url ML-KEM public key); contacts confirm their fingerprint to the owner out of band; (4) new key file passphrases must be at least 12 characters; passphrases come from the terminal without echo, or one line per prompt from piped stdin; (5) the vault name from `simple.md` is the file name, not a format field; (6) content item `mime` is optional. Golden files are regenerated only with `go test ./internal/vault -run Golden -update`. Passphrases are not Unicode-normalised (threat T-21). Not done here by design: `Storage` implementations other than `File` and the shared contract test (TASK-008).

### TASK-005: Secret operations (`add`, `list`, `get`)
- **Status:** complete
- **Depends on:** TASK-004
- **Purpose:** Day-to-day use. Owner unlock is via the ML-KEM owner key file (Q-2).
- **Deliverables:** `internal/vault/items.go` (`PutItem`, `Find`, `Item.Data`), `storage.File.Update` (locked read-modify-write), CLI `add`, `list` and `get`.
- **Acceptance criteria:**
  - [x] Add/list/get work across process runs; every change is a signed event.
  - [x] Concurrent writers do not corrupt the file (atomic write).
- **Verification:** `go test ./...`
- **Evidence:** `go vet ./...` clean; `go test -race -count=1 ./...` passed for all six packages. Cross-builds: `GOOS=windows go build ./...` and `GOOS=js GOARCH=wasm go build ./internal/...` succeed. Library tests: add/replace/find across serialise-parse-unlock cycles; each change is exactly one `content_updated` event with an empty payload, a fresh nonce and a new content hash; rejected changes (duplicate, invalid name or kind, binary in a password, wrong or mixed owner keys, negative time) leave the vault byte-identical; documents round trip all 256 byte values and grow the ciphertext buckets; item names and values never appear in the file or audit events; recovery with `S` still works afterwards; a new chain extends an older seen head and an older copy reads as a rollback. Storage: 12 concurrent `Update` calls lose nothing; errors and nil results leave the file untouched. CLI: items added from an argument, stdin and `-file` are listed sorted, read back exactly (documents byte for byte, `get -o` refuses to overwrite), 5 concurrent `add` processes-worth of goroutines keep all 5 items and a verifying chain of 6 events, a wrong passphrase changes nothing, `FOREVERSAFE_VAULT` defaults work. Manual run of the built binary with piped passphrase and value: add, list, get, verify OK and a wrong passphrase refused.
- **Notes:** Decisions: (1) item names are unique per vault; `add -replace` overwrites and keeps the id and creation time; (2) every `add` verifies the whole chain and the new chain before writing (`update` refuses to commit a change that does not verify); (3) writes go through `File.Update`, which takes an exclusive `flock` on `VAULT.lock` (left next to the vault) and then replaces the file atomically, so concurrent writers serialise instead of losing updates; locking is implemented for Linux, macOS and the BSDs only and `Update` refuses to run elsewhere (TASK-014); (4) values come from an argument, `-file`, or the terminal (no echo) or stdin; passing secrets as arguments is possible but leaves them in shell history, so the usage text prefers the prompt; (5) passphrase is read before the value when both come from stdin; (6) text kinds must be valid UTF-8 (binary goes in documents) so nothing is silently altered by JSON; (7) `get` prints text with a trailing newline and documents raw. The CLI does not yet remember the highest audit head it has seen, so a rollback to an older copy of the vault is not warned about (library support: `Report.Extends`); see TASK-013.

### TASK-006: Recovery flow
- **Status:** complete
- **Depends on:** TASK-004
- **Purpose:** Reconstruct `S` locally from `k` contacts. The vault file alone is enough: the recoverer needs no owner key.
- **Acceptance criteria:**
  - [x] `recover-request` creates an ephemeral ML-KEM keypair; the public key and vault id go to each contact.
  - [x] A contact unwraps their share from the vault file and returns it encrypted to that ephemeral key (bound to vault id and share set).
  - [x] Recovery works with no owner key file and no network.
  - [x] `recover` combines the returned shares, verifies via AEAD, and records an `owner_replaced` audit event.
- **Deliverables:** `internal/vault/recovery.go` (`NewRequest`, `OpenContactShare`, `HeldShare.Return`, `Recover`, `Unlocked.ReplaceOwner`, strict message parsers), CLI `recover-request`, `release-share` and `recover`.
- **Verification:** `go test ./...`; scripted 3-of-5 end-to-end test.
- **Evidence:** `go vet ./...` clean; `go test -count=1 ./...` and `go test -race` passed for all packages; `internal/vault` also passes under `js/wasm` in Node. Library tests: recovery from any three of five contacts without the owner key; two shares or a repeated share fail with `ErrInsufficientShares`; a malicious contact's validly sealed wrong share blocks recovery with exactly `k` returns but is skipped when extra good shares exist; returns for another request, vault, set, slot, tampered, or sealed to another key are skipped; contacts refuse strangers, wrong vault or share set, tampered vault files and tampered wrapped shares; strict message parsing; `ReplaceOwner` keeps the ciphertext, lets only the new key open the vault, is flagged unproven publicly and verified with `S`, and contacts' shares still recover the updated vault; subset iterator covers C(4,2) and C(16,8)=12870. CLI end-to-end (3-of-5, owner key file deleted first): request, three contacts' releases show the same fingerprint, `recover` writes a new vault and owner key, the original is byte-identical, the old owner key no longer opens the recovered vault, new items can be added, and a second recovery with different contacts works. Safeguards: declined release writes nothing; wrong request, owner key file used as contact key, non-contact key, wrong passphrase and existing output files are refused; failed recovery writes neither file; stray returns from another request are rejected. Manual run of the built binary with piped passphrases reproduced the flow.
- **Notes:** Decisions: (1) the one-time recovery key is stored in a passphrase-protected key file (`BASE.key`) because contacts answer later; format.md section 8 updated; (2) `recover` writes a new vault file and new owner key and never modifies the original; (3) recovery tries all `k`-subsets when more than `k` usable shares are supplied, so one malicious contact cannot block it (T-9 now Mitigated); (4) contacts refuse to release from a vault file that fails verification and from a request for another vault or share set; (5) recovery does not change `S`, so if the old owner key was stolen rather than lost the stored secrets should be treated as exposed; the CLI says so. Not yet done: re-splitting contacts (TASK-007); showing contact labels to the recoverer (they are available in the unlocked contents but the CLI does not print them).

### TASK-007: Dynamic contact addition
- **Status:** complete
- **Depends on:** TASK-004
- **Purpose:** Add a contact without re-encrypting contents.
- **Acceptance criteria:**
  - [x] New contact can take part in recovery. `S`, `K_content`, the items and the owner wrap are unchanged; the content is resealed (fresh nonce) only because it holds the contact directory.
  - [x] Re-split reissues all wrapped shares under a new `share_set`; mixing sets fails cleanly.
- **Deliverables:** `Unlocked.Reconfigure`, `AddContact`, `ContactInputs` (and a shared `buildRecovery` used by `Create`); CLI `add-contact` and `contacts`.
- **Verification:** `go test ./...`
- **Evidence:** `go vet ./...` clean; `go test -count=1 ./...` and `go test -race` passed for all packages; `internal/vault` also passes under `js/wasm` in Node; `GOOS=windows go build ./...` succeeds. Library tests: adding a contact to a 3-of-5 vault gives 3-of-6 under share set 2 with every wrapped share reissued, one `recovery_reconfigured` event, an unchanged owner wrap and `S`, items intact, and the new contact recovering together with two old ones; set-1 wraps do not unwrap as set 2; mixing a set-1 share with set-2 shares yields a value that is not `S` and fails content authentication; requests and returns of the wrong set are refused or skipped; a removed contact still recovers the OLD file (documented non-revocation); thresholds change in both directions and the chain verifies across several re-splits; 8 invalid inputs plus wrong owner and a negative time leave the vault byte-identical; 16 contacts allowed, 17 refused. CLI: `add-contact` then `contacts`, `get`, `verify`, a full recovery using the new contact with the new file, and a clear refusal when a contact still holds the previous copy; bad input and a wrong passphrase leave the file untouched. The golden-file test still passes after the `Create` refactor.
- **Notes:** The original criterion said the ciphertext is unchanged; that cannot hold because the encrypted contact directory must list the new contact. What stays unchanged is `S`, the content key and the owner wrap, which is what Q-3 meant by "not re-encrypted". Decisions: (1) existing contacts keep their slots and the new one is appended, so slot numbers only change when contacts are removed (library only); (2) contacts need the new vault file for their reissued shares, so the CLI tells the owner to distribute it; (3) the CLI offers no `remove-contact` because removal does not revoke access (threat T-8); true revocation is TASK-015.

### TASK-008: Storage contract, in-memory backend and verified export/import
- **Status:** complete
- **Depends on:** TASK-005
- **Purpose:** Prove the `Storage` interface with a second backend and one shared contract test, and give users a verified way to move a vault in and out. SQLite was dropped from the MVP (see Decisions): a vault is one opaque blob, so SQL adds a large dependency and attack surface for no benefit.
- **Deliverables:** `Storage` interface with `Read`, `Create`, `Write` and `Update`; `storage.Memory`; `storagetest` contract suite run against `File` and `Memory`; CLI `export` and `import`; a pinned-endianness test.
- **Acceptance criteria:**
  - [x] File and in-memory backends pass one shared contract test: byte-exact round trip, no aliasing, create-without-clobber, atomic replace, serialised concurrent updates, size limit, not-found handling.
  - [x] A vault is byte-identical after a round trip between backends.
  - [x] `export` and `import` verify the vault (structure and audit chain) before copying and never overwrite.
  - [x] All binary encodings are explicitly big-endian and a test pins this.
- **Verification:** `go test ./...`
- **Evidence:** `go vet ./...` clean; `go test -count=1 ./...` and `go test -race -count=1 ./...` passed for all packages; `GOOS=windows go build ./...` and `GOOS=js GOARCH=wasm go build ./internal/crypto ./internal/vault ./internal/storage` succeed. The shared contract in `internal/storage/storagetest` (8 cases: not-found, exact bytes for all 256 values and large data, no aliasing of caller memory, create-never-overwrites, write creates or replaces, exclusive update, 12 concurrent updates lose nothing, 64 MiB limit) passes for both `File` and `Memory`; mutating `Memory.Read` to alias its buffer makes the contract fail. A vault, including a hand-reformatted one, is byte-identical after file -> memory -> memory -> file. `export` and `import` verify structure and audit chain, copy the original bytes, never overwrite, and write nothing for tampered, non-vault or missing input. Endianness: all uses of `encoding/binary` are `BigEndian`; dedicated tests pin `u8/u32/u64/i64`, `enc` prefixes and a hand-built content ciphertext with a big-endian length prefix (a little-endian prefix is rejected); switching `U32` or the content prefix to little-endian makes those tests and the golden-file test fail.
- **Notes:** `ErrNotFound` is `fs.ErrNotExist`, so `errors.Is(err, os.ErrNotExist)` still works. `Storage` gained `Create` and `Update`; `Update` on `File` still needs the platform lock (TASK-014). `export` and `import` are the same verified copy with different framing; for files they are a safe `cp`, and they become the real transfer path for the browser client (TASK-023). Added `storagetest` as the contract any future backend (IndexedDB adapter, SQL) must pass.
- **Notes:** The browser IndexedDB backend lives in TASK-020.

### TASK-016: SQL storage backend
- **Status:** deferred
- **Depends on:** TASK-008
- **Purpose:** Useful only once many vaults share one database, with PostgreSQL or similar in a later phase. Deferred because a single vault is one opaque blob and SQLite adds nothing for it.
- **Evidence:** Not yet implemented

### TASK-010: Wasm build of crypto core and vault operations
- **Status:** complete
- **Depends on:** TASK-005, TASK-006
- **Purpose:** Run every vault operation in the browser from one Go codebase, with the same results as the CLI.
- **Deliverables:** `internal/app` (bytes-in, bytes-out service layer: create, unlock, items, add contact, recovery request, open and release share, recover, verify; stable error codes), `cmd/foreversafe-wasm` (`globalThis.foreversafe` bindings plus a stub for other platforms), `cmd/foreversafe-wasm/testdata/e2e.mjs` and `wasm_test.go`, `docs/wasm-api.md`.
- **Acceptance criteria:**
  - [x] `GOOS=js GOARCH=wasm` binary exposes create/open/add/recover functions to JS.
  - [x] A headless test proves the Wasm output matches the native CLI for a golden vault.
- **Verification:** `GOOS=js GOARCH=wasm go build`, headless Node/browser test.
- **Evidence:** `go vet ./...`, `GOOS=js GOARCH=wasm go vet ./cmd/foreversafe-wasm ./internal/...` and `go test -count=1 ./...` pass; `GOOS=windows go build ./...` succeeds. The module is 6.4 MB (1.8 MB gzipped). `TestWasmMatchesNative` builds it, runs it under Node 26 and checks both directions. Wasm reading the native golden vault equals native: same vault id, head hash, policy and event count, same contact labels and fingerprints, and three golden contacts' share offers show slots 2, 4 and 5 of 3-of-5 with the same request fingerprint. Native reading Wasm's output: the vault Wasm recovered from the golden vault opens natively with the new owner key; a vault created, edited (password, note, a 5300-byte binary document, replace) and extended with a sixth contact in Wasm unlocks natively with its owner key file, has the identical head hash and 6 events, and returns every item byte for byte; a Wasm recovery of that vault using the new and two old contacts opens natively. All 16 error cases return the expected stable codes (no exceptions): wrong passphrase, tampered or non-vault input, duplicate and missing items, binary password, missing or mistyped options, short passphrase, no shares, non-array shares, non-contact key, request for another vault, locked session, unknown offer and no arguments. Timings in Node, default Argon2id (64 MiB): `createVault` about 280 ms including key generation, `recover` about 520 ms, `unlock` about 70 ms for the golden key file (which uses the minimum parameters). `internal/app` also has native tests for the whole lifecycle, stable error codes and the golden vault; they pass with `-race`.
- **Notes:** Decisions: (1) one options object in, one result object out, `ok` plus stable `code`, so the UI never needs exceptions; (2) unlocked vaults live in Go memory behind numeric session handles so Argon2id and ML-KEM run once per unlock, not per operation; (3) the module never persists anything; every change returns the new vault bytes (the page stores them in IndexedDB, TASK-020) and the caller offers a backup; (4) a contact opens a share into an `offer` first and releases it in a second call so the UI can show the details and get confirmation; (5) calls are synchronous and block the thread for a few hundred ms during Argon2id, so the page should host the module in a Web Worker (TASK-019). Known duplication: the CLI re-implements flows that now exist in `internal/app`; moving it onto `internal/app` is TASK-017.

### TASK-011: Local static server
- **Status:** complete
- **Depends on:** TASK-010
- **Purpose:** Single-user local deployment that serves the web app and Wasm. No accounts, no persistence.
- **Deliverables:** `internal/webserver` (config, confined static handler, security headers, Host check, access log, manifest, graceful shutdown), `cmd/foreversafe-server`, `Makefile`, `docs/server.md`.
- **Acceptance criteria:**
  - [x] `foreversafe-server` serves `web/` and the Wasm binary with correct MIME types and a strict CSP.
  - [x] Binds to localhost by default; any other address needs `-allow-remote`; foreign `Host` headers are rejected.
  - [x] Server packages import no crypto/vault code (checked by a test on imports); no write endpoints exist.
- **Verification:** `go test ./...`; `curl` of index and `.wasm`.
- **Evidence:** `make lint` (vet for native and `js/wasm`, gofmt) clean; `go test -race -count=1 ./...` passes, including `internal/webserver` (13 tests). Tests: correct MIME types (`application/wasm`, `text/javascript`, `text/css`, `application/json`, `image/svg+xml`); all 8 security headers on 200, 404, 405 and HEAD responses; the CSP parses to the expected directives and no directive contains `'unsafe-inline'`, `'unsafe-eval'`, `*`, `http:` or `https:`; POST, PUT, DELETE, PATCH, OPTIONS, TRACE, CONNECT and PROPFIND to 6 URLs all return 405 with `Allow: GET, HEAD`; 22 traversal, encoded-traversal, symlink-escape, dotfile, dot-directory, no-index-directory and NUL paths never leak the secret file or hidden content and no directory is listed; ranges (206) and conditional requests (304); Host check for 13 names including rebinding lookalikes; config validation (loopback accepted; `:8080`, `0.0.0.0`, `[::]`, LAN and DNS names refused unless `-allow-remote`); the manifest lists exactly the served files with correct hashes; access log; real sockets (serve, foreign Host gets 421, `Stop` returns nil and the port closes); a `go list -deps` test finds none of `internal/crypto|vault|app|shamir|storage|strictjson` or `golang.org/x/crypto` in the server's dependency graph. Mutation checks: importing `internal/crypto` into the server and disabling the dotfile rule each make a test fail. Manual run of the built binary with curl: `foreversafe.wasm` is `200 application/wasm` with `Cache-Control: no-cache` and the CSP, `.env` and `../etc/passwd` are 404, POST and PUT are 405, a foreign Host is 421, `localhost` is 200, a range request returns the `\0asm` magic, and `-addr :8080` and `-addr 192.168.1.5:80` are refused with an explanation.
- **Notes:** Takes its design from `lws` (`os.Root` confinement, no listings, no dotfiles, GET/HEAD only, timeouts, graceful shutdown on SIGINT/SIGTERM, optional access log) reimplemented compactly with the standard library; `lws`'s Kubernetes probes, Prometheus metrics, JSON config, SPA fallback and precompression are left out for the local single-user phase and can be added with the hosted phase. Additions for this threat model: loopback-only binding, a Host header check (DNS rebinding), a fixed strict CSP and isolation headers that are not configurable, and a startup SHA-256 manifest. Flags instead of a config file. The `style-src 'self'` rule forbids inline styles; WDS does need them, which TASK-018 fixes in the canonical WDS repo rather than relaxing the policy.

### TASK-012: Browser test harness
- **Status:** complete
- **Depends on:** TASK-011
- **Purpose:** Every web task is verified in a real browser. A small Node script drives headless Edge or Chromium over the DevTools protocol, so there is no npm dependency.
- **Deliverables:** `test/browser/cdp.mjs` (launch, connect, evaluate, wait, click, type, screenshot, console and network capture, CSP violation capture), `test/browser/harness_test.go` running it against the real server, a Makefile target.
- **Acceptance criteria:**
  - [x] The harness finds Edge or Chromium, runs headless with a throwaway profile and always cleans up.
  - [x] A test page served by `foreversafe-server` is opened, scripted and read back.
  - [x] CSP violations, console errors, uncaught exceptions and the full list of network requests are captured and asserted on; an inline script on a test page is reported as a violation.
  - [x] Tests skip with a clear message when Node or a browser is missing.
- **Verification:** `go test ./test/...`
- **Evidence:** `go vet`, `gofmt` and `node --check` clean; `go test -count=5 ./test/browser` passes five times in a row against Microsoft Edge 158 (headless). The test drives pages served by the production `webserver` (module script, stylesheet, fetches, a Web Worker, a custom element with an open shadow root, a file input, a Blob download) and checks: clicks (3), typing and clearing, a click inside the shadow root, `setInputFiles` (1234 bytes), a download of 4 exact bytes, reload and a second page, a 500+ byte screenshot; the CSP blocks an inline script (`window.__inline` never set) and a cross-origin fetch and both are reported by `violations()`; console output and the uncaught exception from the page, and the worker's console output, are captured; every page request is recorded with status 200 and the worker's own fetch is recorded under a `worker:` target; timeout and evaluate errors name what failed and show recent console output; a bad executable gives `cannot start ...` and leaves no temp directory; after `close()` the browser process is gone and its profile directory removed (no `foreversafe-browser-*` directories left in `/tmp` after five runs). `FOREVERSAFE_BROWSER=off` and a PATH without Node each make the test skip with a reason.
- **Notes:** Deliverables as built: `test/browser/cdp.mjs`, `test/browser/selftest.mjs`, `test/browser/harness_test.go`, `internal/browsertest` (starts the real server, runs a script, returns its `RESULT` JSON, skips cleanly), `docs/browser-tests.md`. Findings that shape later tasks: a request the CSP blocks never reaches the network layer, so it shows up only in `violations()`, and "only static requests" assertions must check both; a worker script's response arrives on the worker's DevTools session, so requests are keyed by request id alone. No Makefile change was needed: `make test` already runs `./test/...`.
- **Notes:** Node 26 has a global `WebSocket`, so no packages are needed.

### TASK-018: WDS under the strict CSP
- **Status:** complete
- **Depends on:** TASK-012
- **Purpose:** The WDS modal, drawer and toast build their styles from a `<style>` element in their shadow DOM, which our `style-src 'self'` policy blocks. Decision: fix the canonical WDS repo rather than relax the CSP.
- **Deliverables:** in `/Users/vanilla/git/appexuk/wds`: the three components build their styles as constructable stylesheets (`adoptedStyleSheets`); a new external `theme-init.js` so the theme bootstrap needs no inline script; README "Content-Security-Policy" section; changelog 0.1.1. In this repo: `make wds` vendors the runtime files (`wds.css`, `wds.js`, `theme-init.js`, `tokens/`, `base/`, `icons/`, `components/`) into `web/wds/` with `wds.manifest`; `test/browser/wds_test.go` and `test/browser/wds.mjs`.
- **Acceptance criteria:**
  - [x] No `<style>` element, `style=` attribute markup or `eval` remains in WDS component code.
  - [x] A page using modal, drawer, toast and `WDS.confirm()` loads under the server's CSP with zero violations, and the browser test asserts the styles apply (for example the modal backdrop's computed style).
  - [x] The change is made in the canonical repo and the copy under `web/wds/` is identical to it (checked by a hash test).
- **Verification:** `go test ./test/...`; open the WDS docs page through the server.
- **Evidence:** `make lint` clean; `go test -count=3 -run WDS ./test/browser` passes; the whole suite passes (see Progress). Static scan of every vendored `.js` and `.css` file (40 files) finds no `<style>` element, `style=` markup, `setAttribute("style")`, `cssText`, `eval`, `new Function`, inline handler, `javascript:` URL or external CSS URL (mentions in comments are ignored). In Edge 158 under the production server's CSP: the modal, drawer and toast containers each have exactly one adopted stylesheet and no `<style>` element; the styles are applied, not merely unblocked (modal: flex column, 12px radius, token box-shadow, 480px wide, backdrop `rgba(2, 6, 23, 0.65)`, 24px body padding; drawer: 320px wide, full height, flush right; toast: flex with shadow and background; `WDS.confirm` dialog 360px wide). `WDS.confirm` resolves `true` on Confirm and `false` on Cancel and on Escape; `theme-init.js` applies a saved `dark` theme after reload and `WDS.theme.set("light")` works. Across the whole run there are zero CSP violations, zero exceptions, zero console errors, and every request is a same-origin GET answered 200 or 304 (revalidation after reload). Negative control: a page that builds a shadow-DOM `<style>` the pre-0.1.1 way is reported as a `style-src` violation and stays unstyled, so the test would catch a regression. `TestVendoredWDSManifest` pins every vendored file by SHA-256 so the copy cannot be edited in place; `TestVendoredWDSMatchesCanonicalRepo` checks it equals the canonical repo when that sits next to this one (skipped otherwise).
- **Notes:** Decisions: (1) constructable stylesheets, not external CSS files or CSP hashes, as chosen; one shared `CSSStyleSheet` per component; there is no `<style>` fallback because every current browser supports `adoptedStyleSheets`; (2) the canonical WDS working tree already contained uncommitted work (a toast redesign, `button.css`, `tokens.css`, `docs/index.html` and a new `components/secret/`); I changed only the embedding of styles in the three components plus the README, changelog and `theme-init.js`, and committed nothing. The vendored copy is the current working tree, so it includes that pending work; (3) the vendored subset omits `docs/` and `examples/`, which use inline styles and are not needed at runtime; (4) a page must include `<link rel="icon" href="data:,">` to avoid a favicon 404; (5) `wds.js` does not import `components/secret/wds-secret.js` and `wds.css` does not import `secret.css`, so TASK-022 must import them (and `<wds-secret>` should be checked for CSP safety there; it passed the static scan). The WDS docs page itself is unchanged and still uses inline styles, so it is not served by this app.

### TASK-019: Web foundation: shell, Worker host and build
- **Status:** complete
- **Depends on:** TASK-010, TASK-011, TASK-018
- **Purpose:** The page, the Wasm module in a Web Worker and a promise-based client, so later tasks only add screens.
- **Deliverables:** `make web` (builds `web/foreversafe.wasm`, copies `web/wasm_exec.js`, vendors WDS), `web/index.html` on the WDS app shell, `web/app.js`, `web/router.js`, `web/worker.js` and `web/api.js` (request/response over `postMessage`, transferable buffers, a method whitelist, errors as the stable codes from `docs/wasm-api.md`), and `test/browser/app.mjs`, `app_test.go`, `main_test.go`. The browser tests moved from `web/test/` to `test/browser/` so `web/` contains only what the server serves.
- **Acceptance criteria:**
  - [x] The page loads from the real server with zero CSP violations and requests only static assets.
  - [x] The Wasm module runs in a Worker and the page shows its `version()` result; the main thread stays responsive during a 64 MiB Argon2id call (asserted by a heartbeat in the browser test).
  - [x] Only tokens (`var(--wds-*)`) are used for colour and spacing; WDS is linked as `wds.css` and `wds.js` (module).
  - [x] A Wasm load failure shows an error state instead of a blank page.
- **Verification:** `go test ./test/...`
- **Evidence:** `make lint` clean; `go test -count=1 ./...` passes for all packages including `test/browser` (about 23 s). In Edge 158 against the production server: the page reaches `ready` with the suite shown (ML-KEM-768, ML-DSA-65, XChaCha20-Poly1305, Argon2id, format version 1); `window.foreversafe` is `undefined` on the main thread and `foreversafe.wasm` is fetched by the worker as `application/wasm`; the self-test (2 contact keys, create, put, lock, unlock, get, verify, all in memory with random passphrases) passes in about 1.1 to 1.2 s while a 10 ms heartbeat on the main thread sees a longest gap of 19 to 29 ms over about 120 beats, and a deliberate 300 ms busy loop is measured as 301 ms, so the measurement would notice blocking; the client API rejects unknown methods and `constructor` with `unknown_method`, junk files with `bad_file`, missing options with `invalid_input`, matches parallel calls to their own results, transfers buffers (the source detaches) and returns `closed` after `close()`; the hash router and the theme toggle work; zero CSP violations, exceptions or console errors, and every request is a same-origin GET with no body answered 200 or 304. Failure states: a missing `foreversafe.wasm` shows the error state with "HTTP 404", a corrupt module shows a compile error, and a missing `wasm_exec.js` names that file; in each the badge says Failed, the Reload button is shown, the self-test is disabled and the page itself throws nothing. A source scan finds in `index.html` no inline script, `<style>`, `style=`, inline handler, hard-coded colour or length or external resource (WDS linked as `/wds/wds.css` and `/wds/wds.js` as a module, theme bootstrap from `/wds/theme-init.js`), and in the app scripts no `innerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function` or remote URL. There is no app stylesheet: layout uses only WDS classes (`wds-stack`, `wds-gap-*`, cards, badges, empty state).
- **Notes:** Decisions: (1) one classic worker (`importScripts("/wasm_exec.js")`) owns the module and every unlocked vault; `client.close()` terminates it, discarding unlocked secrets; (2) the worker answers only names the module exports, so the page cannot invoke arbitrary properties; (3) the worker reports load failures once as `failed` and the client rejects with `module_unavailable`, so the page shows an error state, not a blank screen; (4) toasts are shown bottom-right because the default top-right position covers the navbar controls; (5) the self-test is a visible proof that the module works in this browser, using random in-memory passphrases that are never displayed; (6) build outputs (`web/foreversafe.wasm`, `web/wasm_exec.js`) are created by `make web` and removed by `make clean`; `wds.manifest` moved to the repository root. Argon2id at the default cost takes roughly 280 ms per call in the browser, so the self-test's four derivations explain its 1.1 s.

### TASK-020: Browser vault store
- **Status:** complete
- **Depends on:** TASK-019
- **Purpose:** Persist vaults in IndexedDB and remember the highest audit head seen for each vault (rollback warning, threat T-13).
- **Deliverables:** `web/store.js` (IndexedDB: vault bytes, metadata, opt-in key files, highest head seen, atomic optimistic commit), `web/vaults.js` (verify-then-save policy, `HistoryError`, persistence helpers, the key-file opt-in and its warning), `web/vaults-view.js` and the Vaults and Browser storage cards in `index.html`; Go/Wasm `verifyVault` gained `seenSeq` and `seenHead` and returns `history` (`new`, `same`, `extends`, `rollback`, `fork`); `test/browser/store.mjs` and `store_test.go`.
- **Acceptance criteria:**
  - [x] Vault bytes round trip exactly through IndexedDB, including across a page reload.
  - [x] Saving a vault whose head regresses or forks from the remembered one is refused or flagged using the Wasm `verifyVault` head and sequence.
  - [x] Persistent storage is requested and its result shown to the user.
  - [x] Decision Q-15 is recorded before the owner key file is stored anywhere: opt-in per vault, behind the warning in `KEY_FILE_WARNING`.
- **Verification:** `go test ./test/...`
- **Evidence:** `make lint` clean; `go test -count=1 ./...` passes for all packages, `go test -count=3 -run TestBrowserVaultStore ./test/browser` passes three times (Edge 158); `internal/app` has a native test of all five history outcomes. Raw store: vault bytes (all 256 values, and 1 MiB) round trip exactly, `list()` returns summaries without bytes, commits based on a stale head (wrong head, `null` when one exists, a new id) are refused with `stale_head` and write nothing, a good commit keeps name and creation time, a default name is `Vault <id prefix>`, key files are separate (unknown vault, non-bytes refused), data survives closing and reopening and a page reload, `delete` removes the vault and key file but keeps the head and `forgetHead` removes it, and a browser without IndexedDB gives `unavailable`. Save policy with real vaults (Argon2id, ML-KEM, ML-DSA all in the Wasm worker): `new`, `extends`, `same`; a name given once is kept; an older copy is refused as `rollback` and a divergent one as `fork` with explanatory messages and the store untouched; `force` accepts the older copy and resets the head, after which the newer copy `extends` again; a tampered vault gives `verification_failed` and junk gives `bad_file`, neither changing the store; two connections racing with competing histories give exactly one `saved` and one `fork`, and two identical saves both succeed; the first save requests persistence once and later saves do not; `requestPersistence` and `storageStatus` handle granted, denied, throwing and absent storage managers. Key-file opt-in: declining stores nothing, accepting stores the bytes, and the warning says the key file is protected by the passphrase, that anyone who copies the browser's data gets vault and key file, that the browser may clear its data, that a download is possible and that recovery contacts' shares still work. Vaults screen: two saved vaults are listed with name, id prefix, size, history and key-file badge; Download key file returns the stored bytes; Forget key file and Delete each open a `WDS.confirm` dialog, cancelling changes nothing and confirming removes it (toasts shown), a deleted vault's head is still remembered; the storage card shows Persistent or Best effort with usage, and the Make storage persistent button (shown only when not persistent) grants and updates the badge; deleting the last vault brings back the empty state; with IndexedDB removed the page shows Unavailable, an error toast and no exceptions. Throughout: zero CSP violations, exceptions or console errors, and every request is a same-origin GET with no body.
- **Notes:** Decisions: (1) vault bytes, metadata, key files and heads are separate object stores so the list never loads vault bytes and a key file can be dropped without touching the vault; (2) the highest head is kept after a vault is deleted so restoring an old copy is still flagged, and a user who really wants an older copy passes `force`; (3) saving verifies in the Wasm worker, compares with the remembered head, then commits atomically with the head it checked against, retrying if another tab got there first, so two tabs cannot silently overwrite each other's history; (4) the vault name is metadata in the store, not part of the `.fsv` format; (5) persistence is requested once, after the first successful save, and from a button; (6) the Vaults screen is the default view. Defect found and fixed while testing: the Status view stayed visible beside the Vaults view because `.wds-stack` (flex) overrides the `hidden` attribute, and the TASK-019 test only checked the property. The canonical WDS reset now has `[hidden] { display: none !important }` (changelog 0.1.2, re-vendored), and the app test now asserts that no element with `hidden` is displayed. Not done here by design: creating, unlocking, importing and exporting vaults (TASK-021, TASK-023) and the backup prompt.

### TASK-021: Create and unlock screens
- **Status:** complete
- **Depends on:** TASK-020
- **Purpose:** The owner can create a vault from the browser and open it again.
- **Deliverables:** `web/create-view.js`, `unlock-view.js`, `vault-view.js`, `session.js` (the one open vault, auto-lock), `notify.js` (toast position), `messages.js` (plain-language messages for the stable error codes), `dom.js`, the Create, Unlock and Vault sections of `index.html`; Wasm `fingerprint` function; creation problems now map to `invalid_input`; `test/browser/create.mjs` and `create_test.go`.
- **Acceptance criteria:**
  - [x] A vault is created, saved to IndexedDB, locked and unlocked again after a reload.
  - [x] A wrong passphrase, a wrong key file and a tampered vault each show the stable error code's message, and nothing is changed.
  - [x] Passphrases and secrets never appear in the DOM after submission or in any network request.
- **Verification:** `go test ./test/...`
- **Evidence:** `make lint` clean; `go test -count=1 ./...` passes for every package (browser tests about 41 s) and `TestCreateAndUnlockFlows` passed three times in a row (Edge 158). The scenario drives the real UI. Form: three contact rows, threshold choices `2 of 3` and `3 of 3` with `2` preselected and the choices following the number of contacts (`2 of 4` to `4 of 4` with four); password fields are `type=password`. Validation: an empty submit shows the name, contact, public key and passphrase errors and focuses the first invalid field; a duplicate public key, a non-key, a short passphrase and a mismatched confirmation each get a specific message. Each pasted key shows the fingerprint the contact will read out, equal to the one the contact's own page shows. Creating: the opt-in warning appears on submit and declining it still creates the vault; both passphrase fields are empty while the vault is being created; the result shows the policy, the fingerprints of all three contacts for out-of-band confirmation, and downloads a vault file and an owner key file that parse (`foreversafe-vault`, `foreversafe-keyfile` of kind `owner`); "Open the vault" stays disabled until the key file is downloaded, the user states a copy exists, or the browser keeps one; leaving and returning to the result keeps the key file in memory until the user continues; the vault is saved to IndexedDB (name `Personal`, no key file, 1 event). The open vault shows its name, policy, contacts, share set and event count, and a sidebar link that exists only while a vault is unlocked; Lock returns to the list; `#/vault` while locked redirects to `#/vaults`. Unlocking: after a reload the vault is listed and Open leads to a form titled `Unlock “Personal”`; each failure leaves the user on the form with the passphrase field cleared and the store byte-identical: no key file chosen and none stored, a wrong passphrase, another vault's key file, a contact key file, and a tampered vault in the store (`failed verification`); the right key file and passphrase open it. A second vault created with the key-file opt-in accepted shows `A copy is stored in this browser`, needs no download to continue, and later unlocks with the passphrase alone (and refuses a wrong one) because the stored key file is used. The passphrases, including wrong ones, are never found in the page's HTML, input values or visible text after creating, after failures or after unlocking. Auto-lock fires once after the idle time, is postponed by pointer and key activity and does not fire after `stop()`. With IndexedDB removed, creating still works, the result says the key file is the only copy and demands a download, with no violation or exception. Throughout: zero CSP violations, exceptions or console errors; every request is a same-origin GET with no body or query string.
- **Notes:** Decisions: (1) passphrases are read into a local variable and the inputs cleared before any work starts, so nothing on the page keeps them; (2) a vault is saved to the store before the result is shown, and the owner key file stays in memory only until the user continues; (3) the "Open the vault" button is guarded because the key file is the one thing that cannot be recreated; (4) the opt-in warning is asked on submit, and declining only means the key file is not stored; (5) the idle auto-lock is five minutes (`AUTO_LOCK_MS`); its timer logic is tested directly, the five-minute wiring is not waited out; (6) errors reach people through `describeError`, never as raw codes. Defects found by the new tests and fixed: toasts at the bottom right covered the primary button of every card and swallowed a click, so all toasts now go through `notify.js` and appear bottom-left; the test harness now fails a click that another element would receive, naming the covering element, so a UI regression like this cannot hide; `data:` URLs (such as the select arrow) are no longer counted as network requests. Not done by design: showing or changing items (TASK-022), backups and import/export (TASK-023), adding contacts and contact key generation in the UI (TASK-024), recovery (TASK-025).

### TASK-022: Item screens
- **Status:** complete
- **Depends on:** TASK-021
- **Purpose:** Day-to-day use: store, read and replace secrets, notes and documents.
- **Deliverables:** item list (WDS table), add and replace forms, item view with `<wds-secret>`, document upload and download.
- **Acceptance criteria:**
  - [x] Add, replace and view work for passwords, notes and binary documents, which survive a reload byte for byte.
  - [x] Secret values are hidden by default and not present in the DOM until revealed.
  - [x] Each change is saved to IndexedDB and returned vault bytes are verified before saving.
- **Verification:** `go test ./test/...`
- **Evidence:** `make lint` clean; `go test -count=1 ./...` all green. `TestItemScreens` (`test/browser/items.mjs`) covers add password, note and document, duplicate-name refusal, secrets absent from the DOM until revealed, copy, byte-exact document download, replace, one saved event per change, lock/reload/unlock persistence, the "another tab saved a different history" unsaved banner with download and retry, and the lock-with-unsaved-change warning. Browser tests now fail on console warnings as well as errors.
- **Notes:** Decisions: (1) a failed save keeps the change in memory, shows the unsaved banner (retry or download) and asks before locking; (2) secrets are fetched with `getItem` only when viewed and are wiped when the drawer closes; notes stay hidden until asked. Fixes made in canonical WDS (0.1.3, 0.1.4) and re-vendored: `<wds-secret>` held the value as an attribute, so hidden secrets sat in the DOM (now a private field); its `eye`, `eye-off` and `copy` icons did not exist (added). Defect found and fixed: pressing Open on the vault list before the Wasm module had started did nothing; it is now queued, and if the module failed the unlock screen says so. Not done by design: removing or renaming items (TASK-013, TASK-027).

### TASK-023: Backup prompts, export and import
- **Status:** complete
- **Depends on:** TASK-022
- **Purpose:** Browser storage can be evicted; every change prompts for a backup (decision Q-13) and vaults move in and out as `.fsv` files.
- **Deliverables:** backup prompt after every change (dismissible), export and import of `.fsv` with verification, rollback and fork warnings in the UI.
- **Acceptance criteria:**
  - [x] Every vault change shows a backup prompt; dismissing it never blocks work.
  - [x] Export downloads the byte-identical vault; import verifies before saving and refuses to overwrite a different vault of the same id without confirmation.
  - [x] Importing an older copy of a stored vault shows a rollback warning.
- **Verification:** `go test ./test/...`
- **Evidence:** `make lint` clean; `go test -count=1 ./...` all green. `TestBackupAndImport` (`test/browser/backup.mjs`): the prompt shows for a never-backed-up vault and again after every change ("1 change since your last backup", "2 changes ..."), dismissal hides it until the next change, and the downloaded backups are byte-identical to the stored vault; the Vaults list shows "Backed up" or "N changes not backed up" and exports the stored bytes; import: an older copy asks first with the rollback warning and cancelling changes nothing, the identical copy is a no-op, a diverging copy shows the "different history" warning, a confirmed rollback is stored and tracked, a newer copy asks before replacing, an open vault is never replaced, a junk file is refused with nothing changed, a deleted vault is restored under the file's name, and an older copy is still flagged as a rollback after the vault was deleted from the browser.
- **Notes:** Decisions: (1) the prompt is a dismissible banner on the vault screen, not a toast: a toast disappears on its own and would be missed, and the banner returns on every change and on the next unlock; (2) what counts as backed up is recorded per vault in the store (`backedUpSeq`, the highest event in a file the user downloaded; it never goes down) and is set by every vault download, export or import, so the Vaults list and the banner agree; (3) import checks the file first (verification, then history against the highest head ever seen), and only asks when it would replace a stored copy or go backwards or sideways; (4) a forced rollback or fork makes the imported head the one tracked from then on; (5) a vault that is unlocked cannot be replaced by an import, so a session never runs on bytes that were swapped under it; (6) exporting needs no cryptography module, importing does (it verifies). Existing screens were adjusted for the new Backup column and menu entry. Not done: remembering the highest head for the CLI (TASK-013).

### TASK-024: Contact screens
- **Status:** complete
- **Depends on:** TASK-021
- **Purpose:** Contacts generate their keys in the browser, and the owner manages the recovery circle.
- **Deliverables:** "I am a contact" page (generate key file and public key, show the fingerprint), owner contact list (index, label, fingerprint) and add-contact form with the re-split explanation and fingerprint confirmation.
- **Acceptance criteria:**
  - [x] A contact key pair is generated and downloaded; its fingerprint matches the one the owner sees after pasting the public key.
  - [x] Adding a contact shows the new policy and share set and prompts the owner to distribute the updated vault file.
  - [x] The UI states that adding a contact does not revoke anyone.
- **Verification:** `go test ./test/...`
- **Evidence:** `make lint` clean; `go test -count=1 ./...` all green. `TestContactScreens` (`test/browser/contacts.mjs`): passphrase validation, key generated and downloaded, passphrase inputs cleared, fingerprint on the contact page equals the one the owner sees, bad and duplicate keys refused, an unconfirmed fingerprint refused with the store untouched, threshold choice, one signed event added and persisted (reload shows 3 of 3), downloaded vault byte-identical to the stored one, and the downloaded contact key file opens its share (`openShare`: slot 3, share set 2) from the updated vault.
- **Notes:** Decisions: (1) the contact page keeps nothing in the browser; the key file exists only in memory until downloaded and leaving the page discards it, which the page says; (2) the owner must tick that the fingerprint was confirmed out of band before a contact can be added; (3) the threshold can be kept or raised when adding (the new total is the upper bound); (4) the owner sees the new policy and share set, the instruction to send the updated vault file, and that adding does not revoke anyone, both in the add form and in a notice after adding; (5) saving moved out of the item screen into `web/persist.js` so items and contacts share one unsaved-change path. Limits: at most 16 contacts (the button is disabled at the limit); labels must be unique ignoring case; revocation by rotating the secret is TASK-015.

### TASK-025: Recovery screens
- **Status:** complete
- **Depends on:** TASK-021, TASK-024
- **Purpose:** The recoverer and the contacts can complete a recovery in the browser.
- **Deliverables:** recoverer flow (request file and one-time key, collect share files, recover, new owner key file), contact flow (load vault and request, show the details and fingerprint, confirm with a typed or explicit confirmation, release).
- **Acceptance criteria:**
  - [x] A 3-of-5 recovery completes in the browser using three contacts' pages, with no owner key.
  - [x] A contact must see the vault id, slot, policy, share set and request fingerprint and confirm before the share file is produced.
  - [x] Wrong, missing or stale shares show clear errors and write nothing.
- **Verification:** `go test ./test/...`
- **Evidence:** `make lint` clean; `go test -count=1 ./...` all green. `TestRecoveryScreens` (`test/browser/recover.mjs`) on a browser that has never seen the vault: request created and its two files downloaded; three contacts each open their share on the help page (details checked, wrong passphrase refused, empty and wrong typed fingerprints refused with nothing released, fingerprint accepted in capitals with dashes); five failure cases write nothing to browser storage (two shares only, a stale share from another request, a non-share file, wrong one-time passphrase, with "N share files were given and M matched"); the 3-of-5 recovery then opens the vault with its item intact, the new owner key file unlocks the stored vault after a reload, and the old owner key is refused (`wrong_owner`).
- **Notes:** Decisions: (1) two separate screens, "Recover a vault" (recoverer, two steps) and "Help someone recover" (contact), all inputs are files the person chooses, so the flows survive days between request and replies; (2) the contact releases a share only after typing the request fingerprint read to them out of band (spaces, dashes and case ignored), which also proves they chose the right request file; (3) the one-time key and the new owner key file live in memory until downloaded or the page reloads, and the new owner key file is stored in the browser only on opt-in with the same warning as at creation; (4) a stale stored key file for a recovered vault is deleted because it no longer opens it; (5) if the recovered vault cannot be stored (for example it conflicts with a newer stored history) the vault is still opened, and the unsaved-change banner offers a download; (6) an unreleased share is closed (zeroised) when the contact leaves the page or cancels. Found and fixed during the work: the contact page could not process a second request without leaving it, so the released card has "Help with another request". Not done: importing a recovered vault file over an existing stored vault of the same id with an explicit rollback prompt (TASK-023).

### TASK-026: Page integrity and end-to-end proof
- **Status:** complete
- **Depends on:** TASK-022, TASK-023, TASK-025
- **Purpose:** Close threat T-1 as far as a browser app can, and prove the headline claims end to end.
- **Deliverables:** subresource integrity attributes and a pinned Wasm hash generated by `make web`, a scripted 3-of-5 scenario (create, add secret, add contact, back up, recover), a network-capture assertion.
- **Acceptance criteria:**
  - [x] The page refuses to run a Wasm module whose SHA-256 differs from the pinned one, and shows why.
  - [x] Across the whole scenario the only requests are static assets from this origin, and no request body or URL contains a passphrase, plaintext secret or `S`.
  - [x] The full scenario passes headless.
- **Verification:** `go test ./test/...`
- **Evidence:** `make lint` clean; `go test -count=1 ./...` all green. `internal/pin` (+ `cmd/foreversafe-pin`, run by `make web`) writes SRI and the SHA-256 pins into `web/index.html` and `TestCommittedPinsAreCurrent` fails if they are stale; unit tests cover every kind of drift. `integrity_test.go` loads tampered sites in the browser: an altered `foreversafe.wasm` is not run (the Status page and a banner say "foreversafe.wasm does not match the hash pinned in this page ... so it was not run"); altered `worker.js` or `wasm_exec.js` stop the Worker before the Wasm is even fetched; altered `app.js`, `items-view.js`, `wds/wds.js`, a WDS component or the stylesheet are refused by the browser and named in the banner, and an altered `app.js` or module means nothing starts; a page with no pins fails closed. `TestFullScenarioThroughTheUI` (`e2e.mjs`): five contacts generate keys on their own page, the owner creates a 3-of-4 vault, stores a secret, adds the fifth contact (fingerprint equal on both sides), backs up, deletes the browser copy and loses the owner key, and contacts 1, 3 and 5 recover it from the backup file alone, secret intact. Every request in the scenario is a body-less GET for a file the site serves (checked against the site's file list), with no query string; no passphrase or secret is in any URL, in the page, or in what the browser stored (IndexedDB vault and key file bytes scanned).
- **Notes:** Decisions: (1) `web/index.html` carries the pins between `pins:begin` and `pins:end`; `make web` regenerates them, so after editing anything under `web/` run `make web` or `make run`; (2) SRI covers the entry scripts and the stylesheet, and every other module is `modulepreload`ed with its own `integrity` so the browser's module map holds verified bytes (CSP forbids the inline import map that would otherwise carry them); (3) the browser cannot pin a Worker's scripts, so the page hashes `worker.js` and `wasm_exec.js` just before starting the Worker, and the Worker hashes `foreversafe.wasm` and instantiates exactly those bytes (streaming compilation is gone, which costs a little start-up time); (4) `integrity-guard.js` reports failed loads on the page; an altered guard is simply not run by the browser; (5) `S` cannot be observed from outside the Wasm module, so that part of the claim rests on the request shape (nothing but body-less GETs for static files, enforced by CSP `connect-src 'self'`) plus the plaintext scans. Limits (also in `docs/server.md`): the pins are in `index.html`, so a server that rewrites it also defeats them; hashing needs a secure context; `@import`ed CSS is not individually pinned. The e2e script found nothing wrong but showed that a bottom-left toast can sit over an item row for a few seconds; the test waits for toasts to clear rather than clicking through them.

### TASK-027: Item removal and rename in the UI
- **Status:** complete
- **Depends on:** TASK-013, TASK-022
- **Purpose:** Delete flows use `WDS.confirm()`. The app and Wasm surfaces expose remove and rename now that the vault layer has those operations.
- **Acceptance criteria:**
  - [x] Removing an item asks for confirmation through `WDS.confirm()` and is one signed event; renaming likewise.
- **Verification:** `go test ./test/...`
- **Evidence:** `make lint` clean; `go test -count=1 ./...` all green. Native `internal/app` lifecycle test now renames and removes items and verifies removal across a new process and recovery. The Node/Wasm native-interop test drives `renameItem` and `removeItem`, checks stable `item_not_found` errors, and verifies the resulting vault in both directions. `TestItemRenameAndRemove` (`test/browser/item_mutations.mjs`) checks occupied-name and empty-name rename refusals, a successful rename preserving the value, cancel and confirm for removal, reload persistence, and zero CSP/console/exception violations. The app API whitelist test includes both new methods.
- **Notes:** Decisions: (1) the item row menu now offers View, Replace, Rename and Remove; Rename opens a small WDS drawer and Remove uses `WDS.confirm()` with a danger action; (2) rename keeps the item id, kind, value and creation time, and refuses a duplicate or invalid name; (3) remove keeps the change in memory and shares the same save/unsaved/backup path as every other item change; cancelling the confirmation changes no vault bytes; (4) removed item names and values are not in the next sealed contents. Not done: bulk remove/rename and item audit filtering.

### TASK-013: Item removal, rename and CLI rollback warning
- **Status:** complete
- **Depends on:** TASK-005
- **Purpose:** Complete day-to-day item management and give the CLI the rollback protection the threat model (T-13) calls for.
- **Acceptance criteria:**
  - [x] `remove NAME` (asks for confirmation unless `-y`) and `rename OLD NEW` are one signed event each.
  - [x] The CLI remembers the highest audit head per vault id in a local state file and refuses or warns when a vault regresses or forks (`ErrRollback`, `ErrFork`).
  - [x] Removed items are gone from the next sealed content.
- **Verification:** `go test ./...`
- **Evidence:** `make lint` clean; `go test -count=1 ./...` all green, and `go test -race` on `internal/heads`, `internal/vault` and `cmd/fs`. `internal/vault`: `TestRemoveItemIsOneEventAndGoneFromTheNextContent` (one `content_updated` event, contents resealed with a fresh nonce, the other item intact, a re-added name is a new item, refusals change nothing) and `TestRenameItemKeepsTheItem` (id, value, kind, MIME and creation time kept; missing, taken, same, empty, control-character, too-long and wrong-owner refused with the vault byte-identical). `internal/heads`: remembers the highest head, refuses a rollback every time without moving the reference, accepts one on request, finds a fork, keeps vaults apart, and fails closed on a damaged state file. `cmd/fs`: `TestRemoveItem` (declining and a missing item change nothing and the missing one is not asked about; `-y`; wrong passphrase), `TestRenameItem`, `TestRolledBackCopyIsRefusedByEveryCommand` (list, get, contacts, add, remove, rename, verify, export and add-contact refuse an older copy and leave the file untouched; another machine is unaffected; `-accept-rollback` warns and resets the reference), `TestForkedCopyIsRefused`, `TestHistoryIsRememberedAcrossOrdinaryUse` (state file 0600 in a 0700 directory) and `TestDamagedStateFileStopsTheCommand`.
- **Notes:** Decisions: (1) remove and rename reuse the `content_updated` event, so the file format is unchanged (`docs/format.md` only widens its description) and the log still reveals no names; (2) the CLI refuses an older or diverging copy for every command that reads a vault, not just writers, because a stale read hides changes too, and `-accept-rollback` is the one deliberate override; (3) the remembered history is `$FOREVERSAFE_STATE`, else `heads.json` in the user config directory, written atomically under the same lock as vault files, and a damaged file stops the command rather than silently turning protection off; (4) the first sight of a vault on a machine is trusted (the same limit as the browser), and the head is remembered after every successful write, `init` and `recover`; (5) `remove` warns that older copies and backups still hold the item. Not done: the Wasm and app-layer bindings for remove and rename (they belong with TASK-027), `release-share` does not consult the history (the share set already pins which vault generation a contact answers), and Windows (TASK-014).

### TASK-014: Windows file locking
- **Status:** carried over. The task continues in [spec.md](../spec.md#task-014-windows-file-locking), which holds its current status and evidence.

### TASK-015: Revocation by rotating the vault secret
- **Status:** complete
- **Depends on:** TASK-007
- **Purpose:** Re-splitting keeps `S`, so removed contacts and old copies of the file keep working (T-8). Real revocation needs a new `S`.
- **Acceptance criteria:**
  - [x] `rotate` generates a new `S`, re-encrypts the content, rewraps the owner key and issues a fresh share set to the remaining contacts, as one signed event.
  - [x] Shares and files from before the rotation no longer open the new file; this is tested.
  - [x] The CLI states plainly that anything copied from the old file before rotation stays exposed.
- **Verification:** `go test ./...`
- **Evidence:** `make lint` clean; `go test -count=1 ./...` passes, including native, CLI, Node/Wasm and browser suites. `internal/vault` tests prove a 3-of-5 `Rotate(..., remove Eve ...)` becomes 3-of-4 share set 2, one `recovery_reconfigured` event, a new `S`, a replaced owner wrap, fresh wrapped shares, Eve absent from the encrypted directory, an item intact, and a refused unknown contact or bad threshold changing nothing. The old owner key and old vault file remain readable as a separate old copy; Eve's key cannot find a share in the rotated vault. `internal/app.TestRotateInApp` and the Node/Wasm parity test drive `rotateVault`, verify policy and contacts, and recover through the rotated file. `cmd/fs` has `rotate -remove NAME -t K -y`; its test covers cancellation, policy and item preservation, old-file readability, and Eve's revoked key.
- **Notes:** Decisions: (1) rotation increments `share_set`, replaces `S`, reseals content, rewraps the existing owner key and reissues every remaining contact's share in one signed `recovery_reconfigured` event; (2) removed contacts are selected by label and must exist, while at least 2 remaining contacts are required and the threshold must fit the remainder; (3) old shares and old vault files do not open the new secret, but old copies and separately copied plaintext remain exposed and can be recovered independently; (4) the CLI asks for `yes` confirmation, and `-y` is the only non-interactive bypass; (5) `internal/app` and Wasm expose `rotateVault` even though the browser has no dedicated removal UI yet. `Eve` or another named contact is excluded by label, not by public-key replacement.

### TASK-028: Wails desktop application
- **Status:** carried over and completed. Its status and evidence are in the [Phase 3 archive](phase-3-hosted-enterprise-vault.md#task-028-wails-desktop-application).

### TASK-029: Optional recovery contacts
- **Status:** complete
- **Depends on:** TASK-023, TASK-024
- **Purpose:** Support an owner-only vault, with optional recovery contacts at creation or added later.
- **Acceptance criteria:**
  - [x] Creation defaults to no recovery contacts; opting in requires a valid threshold and at least two distinct contacts.
  - [x] Owner-only vaults persist, verify, unlock, and refuse recovery; the interface warns that losing the owner key or passphrase means permanent loss.
  - [x] The owner can later configure at least two contacts atomically, back up the changed vault, and recover using the resulting shares.
  - [x] Existing contact-enabled vaults and creation flows continue working.
- **Verification:** Focused vault and browser tests, then relevant Go and Wasm tests.
- **Evidence:** `go test -count=1 ./...`, `make lint`, and `go test -race -count=1 ./internal/vault ./internal/app` passed. Native tests cover owner-only parsing, unlock, refusal of recovery and incomplete policies, rotation, atomic reconfiguration, and recovery with both newly configured contacts. Browser tests cover the default opt-out, creation with contacts, ignored disabled inputs, key warnings, first-time setup validation, persistence and unlock after reload, existing contact addition, and the original full recovery scenario. The darwin/arm64 desktop bundle was rebuilt and the embedded inputs compared to the updated web/Wasm files; actual desktop WebView behavior remains unverified (TASK-028).
- **Notes:** Encode no recovery as threshold 0, total 0, empty shares and a nonzero share set. Earlier versions reject this policy rather than silently accepting it. Enabling recovery is one signed reconfiguration; never persist an unusable one-contact intermediate state.

### TASK-030: Reliable desktop downloads
- **Status:** complete
- **Depends on:** TASK-028
- **Purpose:** Fix desktop exports that silently fail in the Wails WebView and avoid recording unsaved files as backups.
- **Acceptance criteria:**
  - [x] Desktop download actions open a native save dialog and write the exact requested bytes only to the user's chosen destination.
  - [x] Cancellation or write failure does not mark a vault as backed up or a key as saved, and failures are surfaced.
  - [x] Browser downloads and existing recovery, item, and backup flows continue working.
  - [x] The actual packaged desktop save flow is verified without disturbing the current UAT session.
- **Verification:** Focused desktop and browser tests and a packaged WebView check.
- **Evidence:** User reported that both desktop download buttons did nothing. The prior JavaScript used blob-link downloads and marked them successful without confirmation; Wails' macOS frontend has no download delegate. `go test -count=1 ./...`, `make lint`, and `go test -race -count=1 ./desktop ./internal/storage` passed. Tests cover native byte-exact atomic writes, private permissions, cancellation, dialog/write errors, no backup or key-saved state on cancellation/failure, multi-chunk transfer, and browser flows. A separately built macOS WebView displayed the native dialog; the user saved a disposable vault and owner key. The saved vault passed public signature verification and the owner key had the expected format and mode 0600. The regular app bundle was rebuilt after the user confirmed the original vault was disposable. The two test files were retained at the user's chosen destinations.
- **Notes:** A narrow native save bridge is an intentional exception to TASK-028's no-vault-methods rule: it accepts already-prepared file bytes and a suggested name, but performs no vault or cryptographic operations and only writes to a destination selected in the native dialog. Writes use the existing atomic 0600 file writer. Desktop backup tracking uses a separate confirmed-save sequence, so legacy desktop markers are not trusted. Browser blob downloads cannot report actual completion and retain their existing behavior.

### TASK-031: Windows desktop UAT build
- **Status:** complete
- **Depends on:** TASK-028, TASK-030
- **Purpose:** Produce a Windows desktop executable for user acceptance testing on another computer.
- **Acceptance criteria:**
  - [x] Cross-build a standalone Windows executable with the current web assets and native file-saving bridge, without replacing the macOS app.
  - [x] Verify the executable's platform, embedded assets and build integrity; clearly report that execution on Windows remains unverified.
  - [x] Explain the WebView2 dependency and any signing limitations for UAT.
- **Verification:** Wails Windows build; PE architecture and embedded-asset checks. User Windows runtime testing remains part of TASK-028.
- **Evidence:** Wails v2.17.2 built `desktop/build/bin/ForeverSafe-Windows-amd64.exe` on macOS; `file` reports PE32+ GUI x86-64, Go build metadata reports `windows/amd64` and `wv2runtime.download`. All 38 SRI assets and three SHA-256 assets match their pins and occur byte-for-byte in the executable. SHA-256: `4c7ea5c2c33e17337d636529b40e70a69a6cc2ade1834289d066e27a5a3bdc8a`. Windows storage tests cross-compiled but were not executed. The existing macOS app remains in place.
- **Notes:** This is an unsigned UAT executable for 64-bit Intel/AMD Windows. It requires Microsoft Edge WebView2 Runtime; Wails prompts before downloading it if absent. TASK-028 remains in progress; Windows functionality, including native save dialogs and persistence, has not yet been verified.

### TASK-017: Move the CLI onto the app layer
- **Status:** carried over and completed. Its status and evidence are in the [Phase 3 archive](phase-3-hosted-enterprise-vault.md#task-017-move-the-cli-onto-the-app-layer).

### TASK-009: Docs and hardening pass
- **Status:** carried over and completed. Its status and evidence are in the [Phase 3 archive](phase-3-hosted-enterprise-vault.md#task-009-docs-and-hardening-pass).

### TASK-032: User and technical documentation
- **Status:** complete
- **Depends on:** TASK-026, TASK-029, TASK-030
- **Purpose:** Provide website-ready Markdown for users and a separate technical entry point for security reviewers.
- **Deliverables:** Root README, getting-started and user guides, and a technical security overview linked to existing references.
- **Acceptance criteria:**
  - [x] Getting started explains the current desktop UAT build, vault creation, key protection and backup without promising an installer or audited release.
  - [x] The user guide covers everyday use, optional recovery, contact verification and recovery, including loss and old-copy risks.
  - [x] The technical overview describes implemented algorithms, trust boundaries, limitations and verification references without claiming independent security review.
  - [x] Documentation links and instructions are checked against the current interface and implementation.
- **Verification:** Review user-visible flows and security details against source; check relative Markdown links and any documentation tests.
- **Evidence:** Reviewed the web creation, contact, recovery, item, unlock, storage and backup flows, desktop save bridge, crypto implementation, format and threat model. A local link-and-heading check passed for all four new Markdown files. No documentation-specific test tooling was found; no code was changed. Updated stale format and threat-model references to distinguish implemented CLI rotation from the risks of older copies.
- **Notes:** This documentation request is separate from TASK-009's fuzzing and zeroisation; it does not close the unfinished desktop verification in TASK-028.

### TASK-033: Add ForeverSafe branding to the web frontend
- **Status:** complete
- **Depends on:** TASK-012
- **Purpose:** Make the supplied ForeverSafe artwork visible in the application.
- **Deliverables:** Navbar logo, served SVG asset, and focused browser verification.
- **Acceptance criteria:**
  - [x] The supplied SVG loads as the navbar logo without duplicating the accessible brand name.
  - [x] The logo is visible in light and dark themes and works with the existing security policy.
- **Verification:** Run the app browser test, web source rules and integrity pin check.
- **Evidence:** `go test ./test/browser -run '^(TestAppRunsTheModuleInAWorker|TestWebSourcesFollowTheRules)$' -count=1 -v` passed in a real browser, including both themes and CSP checks; `go run ./cmd/foreversafe-pin -check web` passed. The decorative image uses the WDS avatar's light background so the dark artwork remains visible in dark mode.

### TASK-034: Add the compartment content model and migration
- **Status:** complete
- **Depends on:** TASK-005
- **Purpose:** Preserve existing vault data while upgrading the encrypted content to compartments.
- **Deliverables:** Versioned content model, validation, migration, audit events and focused tests.
- **Acceptance criteria:**
  - [x] Existing flat content migrates to `personal`, preserving items and recovery contacts.
  - [x] New encrypted content uses version 1.1, unique UUIDs and compartment-local item names; outer encryption remains unchanged.
  - [x] Compartment changes and item moves are signed and audited without secret values.
  - [x] Existing name-only operations reject ambiguous names rather than selecting the wrong item.
- **Verification:** Targeted vault and application tests, followed by `go test ./...`.
- **Evidence:** Baseline `go test ./internal/vault ./internal/app` passed; after changes, `go test ./...` and `go test -race ./internal/vault ./internal/app` passed. Tests cover legacy content and contacts, duplicate UUIDs and names, unsupported versions, moves, signed UUID payloads, tampering and ambiguous name-only access.
- **Notes:** The initial `vault_created` event carries the default compartment UUID as an optional fifth payload field. Older four-field events remain valid. Legacy CLI name-only reads and writes fail on ambiguity; no new CLI compartment controls were added.

### TASK-035: Expose compartment operations and persist automatic migration
- **Status:** complete
- **Depends on:** TASK-034
- **Purpose:** Make compartment operations available to the client and safely persist migration.
- **Acceptance criteria:**
  - [x] Unlock and recovery migrate flat content and persist the upgraded file without losing concurrent changes.
  - [x] The Wasm API exposes compartment operations and identifies items unambiguously.
- **Verification:** Application and Wasm tests.
- **Evidence:** `go test ./cmd/foreversafe-wasm` passed, including golden legacy recovery. `TestCompartmentScreensAndLegacyMigration` verified browser migration, conflict refusal, unchanged stored bytes and retry.

### TASK-036: Add compartment controls to the client
- **Status:** complete
- **Depends on:** TASK-035
- **Purpose:** Let users organise and view their existing secrets by compartment.
- **Acceptance criteria:**
  - [x] The user can create and rename compartments, filter items, and add, edit, delete and move items.
  - [x] The user is notified when migration succeeds or fails to save.
- **Verification:** Browser tests and web integrity pin check.
- **Evidence:** `TestCompartmentScreensAndLegacyMigration` passed in a real browser, including duplicate names, rejected conflicting moves, renaming, persistence across reload and failed migration retry. Existing item, unlock and recovery browser tests also passed via `go test ./...`.

### TASK-037: Document and verify compartment compatibility
- **Status:** complete
- **Depends on:** TASK-036
- **Purpose:** Document the implemented encrypted content, audit metadata and backup compatibility.
- **Acceptance criteria:**
  - [x] Format and user documentation describe migration, metadata exposure and older backups accurately.
  - [x] Relevant native, Wasm and browser checks pass.
- **Verification:** `go test ./...`, Wasm build, browser tests and pin check.
- **Evidence:** Updated format, Wasm API, user guide and security overview. `go test ./...`, `make lint`, `go test -race ./internal/vault ./internal/app`, `make wasm pin` and `go run ./cmd/foreversafe-pin -check web` passed.


## Decisions

- 2026-12-15 (compartments): Item names are unique within each compartment, not across the vault. Name-only legacy operations must reject ambiguous names.
- 2026-12-15 (compartments): Older flat-format backups may still be restored and are migrated again. An offline copy cannot be erased or made unreadable by an older client. Existing audit events are outside the encrypted content, so compartment UUIDs in those events are visible in the vault file; names and values remain encrypted.
- 2026-12-11 (Q-1): XChaCha20-Poly1305 for vault contents, as in the idea. Adds `golang.org/x/crypto`. Confirm it builds for `js/wasm`.
- 2026-12-11 (Q-2): Owner opens the vault with an **owner ML-KEM key file**: the vault key `S` is also wrapped to the owner's ML-KEM public key. Contacts are the recovery fallback if the key file is lost.
- 2026-12-11 (Q-3): Adding a contact **re-splits `S`**. Contents are not re-encrypted (`S` unchanged) but every wrapped share is reissued. Shares carry a `share_set` generation number and sets must never be mixed. Consequence: old shares still combine with each other, so adding or removing a contact does **not** revoke earlier shares; real revocation needs a new `S` and re-encryption (separate future task).
- 2026-12-11 (Q-5): No per-share commitments in MVP; AEAD failure detects a bad set but not which share. Revisit with VSS later.
- 2026-12-11 (scope): MVP includes CLI, Wasm and web/server (user choice), not CLI only. Core stays I/O-free so one codebase serves all three.
- 2026-12-11 (Q-4): Recovery needs only the vault file. The recoverer is whoever collects `k` shares; the owner key is not required and `S` is not retained anywhere in clear. The recoverer generates an ephemeral ML-KEM keypair and contacts return their unwrapped share encrypted to it. Losing the owner key file plus fewer than `k` shares means loss. Note: because the recoverer is unauthenticated, contacts must verify requests out-of-band until Q-7 is built.
- 2026-12-11 (Q-6): `mlkem` and `mldsa` are scaffolding only and are not used. Shamir is copied into `internal/shamir`. Stdlib `crypto/mlkem` and `crypto/mldsa` are used directly.
- 2026-12-11 (Q-7): Deferred. The owner will design an authenticated key exchange (AKE) for contact identity and recovery requests. Until then public keys are exchanged out-of-band and fingerprints compared manually. Format v1 must reserve room for contact identity data.
- 2026-12-11 (Q-8): External timestamping is phase 2. Client clocks are assumed synchronised.
- 2026-12-11 (Q-10): Private keys at rest (owner key file, contact keys) are protected with Argon2id (`x/crypto/argon2`, start with RFC 9106 low-memory profile t=3, m=64 MiB, p=4, tuned for Wasm) deriving a 256-bit key for XChaCha20-Poly1305. This is appropriate: 256-bit symmetric keys retain about 128-bit security against quantum attacks, and the KDF parameters are stored in the file header so they can be raised later.
- 2026-12-11 (Q-11): Personal single-user, local deployment; the server persists nothing. Vaults live in the browser (IndexedDB, with `.fsv` export/import for backup) and in files for the CLI. Auth, IdP integration, network-hosted vaults and external databases come in later phases. This supersedes the earlier idea of a server that routes shares and audit events.
- 2026-12-11 (Q-13): The web client requests persistent storage (`navigator.storage.persist()`) and, after every vault change, prompts the user to export a backup `.fsv`.
- 2026-12-11 (Q-14): Out-of-band share return uses a file or base64 text; QR is not required. Recovery is expected to be rare.
- 2026-12-11 (trust model): The owner holds the master (owner) key and can do everything day to day. Contacts are backup only: a contact holds one share, and neither the vault file alone nor one contact can open a vault. The owner must keep the file and key file secure. Collusion of `k` contacts plus the vault file is full compromise and must appear in the threat model (TASK-001).
- 2026-12-11 (Q-7 update): For now the owner establishes trust with share recipients out of band. Authenticated identity (AKE, then IdP integration for a hosted solution) is later. Format v1 reserves an `identity` slot.
- 2026-12-11 (format): Shares and `S` are wrapped with stdlib `crypto/hpke` (RFC 9180; `MLKEM768`, HKDF-SHA256, ChaCha20-Poly1305) rather than a hand-built KEM-DEM. XChaCha20-Poly1305 (Q-1) is used for contents and key files. Contact names and public keys live in the encrypted content, so a stolen file reveals only `k`, `n` and fingerprints. Authenticated bytes use length-prefixed `enc(...)`, so no JSON canonicalisation is needed. Recovery after the owner key is lost creates new owner keys and an `owner_replaced` event with an HMAC proof verifiable only by an `S` holder. Details: [format.md](.././format.md), [threat-model.md](.././threat-model.md).
- 2026-12-11 (storage): SQLite is dropped from the MVP. A vault is one opaque, self-contained blob, so a SQL database adds a large dependency (even pure Go) and attack surface for no benefit; the file backend already has atomic replace and locking. The `Storage` interface remains, and a SQL backend returns when many vaults share one database (TASK-016). JSON stays the file encoding.
- 2026-12-11 (endianness): every multi-byte integer is explicit big-endian (`enc` length prefixes, `u32`/`u64`/`i64`, the content length prefix); nothing is written in native byte order or by dumping structs. The golden vault pins all of these, plus a dedicated test.
- 2026-12-11 (web split): TASK-012 was too large for one session and is split into TASK-012 and TASK-018 to TASK-027, each independently verifiable in a real browser.
- 2026-12-11 (CSP and WDS): the WDS modal, drawer and toast use `<style>` elements in shadow DOM, which `style-src 'self'` blocks. We keep the strict CSP and fix the canonical WDS repo to use constructable stylesheets (`adoptedStyleSheets`), then re-copy it (TASK-018). The vendored copy is never patched.
- 2026-12-11 (browser tests): headless Edge or Chromium driven over the DevTools protocol from a small Node script, with no npm dependency (TASK-012).
- 2026-12-11 (Q-15): The browser may keep the owner key file in IndexedDB, but only if it is passphrase protected (it always is) and the user opts in per vault, after a plain warning: a stolen or copied browser profile then holds the vault and its key file, so only the passphrase stands in the way (threat T-4); and if the browser clears its data, the key file is gone unless it was saved elsewhere, in which case the vault can still be recovered through the recovery contacts' shares. A stored key file can be downloaded (to keep a copy elsewhere) and forgotten at any time.
- 2026-12-11 (Q-12): Plain HTML + JS + Go Wasm using the vendored WDS (see Context).
- 2026-12-12 (UAT): Recovery contacts are optional. Without them the owner key file and passphrase are the only access path; both must be backed up safely. A recovery circle can be configured later with at least two contacts.
- 2026-12-12 (documentation): Publishable user guidance and separately navigable technical documentation are requested before website rendering. Document the present UAT state, not the original aspirational `simple.md`.

## Risks and open questions

- **Q-7 Contact identity (deferred).** AKE design by the owner, IdP integration when hosted. Until then trust is established out of band (threat model T-10, T-11).
- Q-9 (resolved) Product name is ForeverSafe and the CLI is `fs`; licence and target platforms remain open.
- Risk: the toolchain is go 1.27 locally; Wasm browser support for the same stdlib packages is confirmed only under Node so far.
- Risk: `x/crypto` (XChaCha20-Poly1305, Argon2id) must build and run acceptably under `js/wasm`; Argon2id at 64 MiB must be measured in a browser.
- Resolved by TASK-002: `crypto/hpke` private-key serialisation, ML-DSA context support and `x/crypto` under Wasm all work. Argon2id default costs about 282 ms in Wasm under Node and roughly the same in Edge (TASK-019 self-test).
- Risk: nothing here has been audited; Shamir over GF(2^8) is hand-written.


## Final state

- **Status:** complete. TASK-016 is deferred (see its entry). TASK-014 remains in [spec.md](../spec.md#carried-over-tasks-from-earlier-phases); TASK-009, TASK-017 and TASK-028 were completed and moved to the [Phase 3 archive](phase-3-hosted-enterprise-vault.md#earlier-phase-tasks-completed-during-phase-3).
- **Archived:** 2026-12-17
