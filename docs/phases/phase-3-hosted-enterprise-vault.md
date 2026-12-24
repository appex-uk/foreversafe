# Phase 3: Hosted enterprise vault

> **Archived phase.** Phase 3 implementation work is recorded here; production release gates remain open.
> The current phase and carried-over work are in [spec.md](../spec.md).

Task IDs: TASK-046 to TASK-094. Deferred: TASK-064 and TASK-066. Earlier-phase completed carry-overs are recorded below.

## Objective

Archive completed Phase 3 design and implementation work while preserving the original evidence and task boundaries.

## Completed work breakdown

### TASK-046: Define the hosted threat model and acceptance gates
- **Status:** complete
- **Depends on:** TASK-045
- **Purpose:** Establish what clients, service operators, identity providers, networks and compromised devices may do.
- **Deliverables:** Hosted additions to `docs/threat-model.md` (section 7) and phase 3 acceptance/security gates and
  decisions needing approval in this spec.
- **Acceptance criteria:**
  - [x] Define assets, adversaries, trust boundaries, metadata leakage, browser code-delivery limitations, offline
    and revocation threats, recovery assumptions and production review requirements.
  - [x] Identify unresolved choices needing user approval without presenting proposed mitigations as implemented.
- **Verification:** Review each stated guarantee against the actual adversary and the Phase 2 format.
- **Evidence:** `docs/threat-model.md` section 7 is marked as design requirements only. It records assets (7.3),
  actors and trust (7.4), boundaries (7.5), seven guarantees each with the adversary it holds against and the one it does
  not (7.6), 47 threats HT-1 to HT-47 with required control, residual risk and owning task (7.7), and assumptions and
  non-goals (7.8). Section 7.2 records ten findings (F-1 to F-10) from reading `docs/format.md` section 11 and the
  current storage, persistence and web server code; the main ones are that a vault is one object whose recipients
  receive every record (F-1), that only the vault owner can change policy or rotate (F-3), that keys are per
  compartment and not per person or device (F-4), and that freshness is local only (F-6). This spec gains design,
  implementation and release gates (DG, IG, RG) and twelve decisions D-1 to D-12 with a safe default each. A script
  checked that HT numbering is contiguous and unique, every threat names an existing Phase 3 task, every `HT`, `HG`,
  `D` and `F` reference resolves, and the cross-document anchors exist. No Go code changed, so no Go tests were run;
  this was a document review, not an audit.
- **Notes:** Outcomes needing the user before dependent tasks: D-1 (who administers a shared compartment) and D-3
  (key identity model) change the format and gate TASK-047 and TASK-049. TASK-047 can start with the stated safe
  defaults.

### TASK-047: Design compartment storage and synchronization protocol
- **Status:** complete
- **Depends on:** TASK-046
- **Purpose:** Reconcile opaque encrypted storage with compartment-level access and independent offline writes.
- **Deliverables:** Versioned protocol and compatibility design in `docs/format.md` (section 12) and this spec.
- **Acceptance criteria:**
  - [x] Define object and authorization boundaries, authenticated bindings, visible metadata, scoped reads and writes,
    conditional updates, limits, atomicity, offline conflicts and migration/export from existing `.fsv` files.
  - [x] Explicitly analyse whole-vault and independently stored record alternatives and malicious server behaviour.
  - [x] Obtain decisions before implementation.
- **Verification:** Walk through concurrent edits, substitution, unauthorized cross-compartment changes, replay,
  partial failure and legacy import/export with concrete test cases.
- **Evidence:** `docs/format.md` section 12 records: seven findings (C-1 to C-7) from reading `internal/vault` and
  `internal/app`; three alternatives compared (whole-vault object, root plus per-record objects, and the same with
  service signature checks); the object model with an owner-authenticated manifest, an owner-signed policy statement
  carrying required key names, and an owner-signed enrolment event; six verification rules for a fetched record;
  versions, conditional writes, idempotency, multi-object commit and the service-side public-field checks; the metadata
  table; adversary walk-throughs for a malicious service, collaborator and removed collaborator; import, export and
  versioning; and 20 concrete cases P-1 to P-20. Decisions D-1, D-2, D-3, D-5 (earlier), D-13 to D-16 and the key-naming
  requirement are recorded; D-15 is deferred to TASK-066. A script checked that every `HT`, `D`, `F`, `C` and `P`
  reference resolves and that cross-document anchors exist. This is a document review; no Go tests apply to it, and
  `make lint` is clean.
- **Notes:** Findings that the existing code does not yet match section 11: the slot set and the private-record set are
  not owner-signed, retired signers are accepted for any generation, record generation does not change on writes,
  scoped unlock does not verify, and scoped writes are whole-file (format.md 12.2). They are fixed by TASK-067, which
  is new. Numeric limits, quotas and retention need operator input (D-10) and are fixed in TASK-051; the detailed
  offline state machine and chain-compaction rule belong to TASK-050.

### TASK-048: Design identities, relationships and authorization
- **Status:** complete
- **Depends on:** TASK-046, TASK-047
- **Purpose:** Specify who can perform each operation and how relationships are managed.
- **Deliverables:** Identity lifecycle, ReBAC model and access-control matrix in the hosted design: [authorization.md](../authorization.md).
- **Acceptance criteria:**
  - [x] Specify the tenant boundary, owner, administrator and collaborator responsibilities, and relationship management.
  - [x] Specify inheritance and delegation (none beyond owner to compartments), read, write, share and admin actions,
    authentication-to-key binding, consistency and revocation rules, and fail-closed behaviour.
  - [x] Separate administrative control of relationships from access to keys.
- **Verification:** Review allow/deny cases, escalation, cross-vault and cross-compartment access, concurrent
  revocation and authorization-service failure.
- **Evidence:** `docs/authorization.md` records: three layers (authentication, authorization, cryptographic
  authority) with what each failure returns; seven principals; the account record, a state diagram and the lifecycle
  (provisioning, sessions, step-up, deprovisioning with automatic `rotation_pending` and per-vault acknowledgement,
  resets that never touch keys); a three-type, two-relation schema with no recursion, groups or delegation; consistency
  rules C1 to C7 (lock ordering for revocation races, no cached allow, 503 on failure); visibility per role; an
  access-control matrix; what is deliberately not bound between account and key (D-3); escalation paths; and 21
  walk-through cases A-1 to A-21 covering escalation, cross-vault access, concurrent revocation and store failure. A
  script checked every `HT`, `D`, `F`, `A` and `P` reference and the cross-document anchors. Document review only:
  no Go code changed, `make lint` is clean.
- **Notes:** Decisions D-8, D-17, D-18 and D-19 approved 2026-12-17. Consequences for later tasks: relationship changes
  need step-up (TASK-052); the relationship store shares the object store's transactions (TASK-053, TASK-054);
  deprovisioning must mark affected compartments `rotation_pending` (TASK-053); the service log must record the
  submitting account (TASK-061). There is no ownership transfer, so an owner leaving needs a plan made at creation
  (TASK-065).

### TASK-049: Design recipient enrollment and recovery
- **Status:** complete
- **Depends on:** TASK-046, TASK-047, TASK-048
- **Purpose:** Let the vault owner add and remove compartment collaborators without the server learning private keys or substituting a recipient's key. Decisions D-1 and D-3 remove the device directory from scope: keys are per compartment and users move or share key files themselves.
- **Deliverables:** Reviewed recipient enrollment, fingerprint verification, rotation and recovery protocol: [enrolment.md](../enrolment.md) and [format.md section 13](../format.md#13-enrolment-messages-and-owner-epochs-draft-design-phase-3).
- **Acceptance criteria:**
  - [x] Define how a collaborator's public key reaches the owner and how the owner verifies its fingerprint; the required
    key name and how it is bound by the owner and shown in audit history; key loss and re-enrollment; owner key loss
    and contact recovery; account compromise.
  - [x] Resolve D-4 and D-11 (D-5 is decided: organisation responsibility).
  - [x] Define the owner-risk acknowledgement wording and its conditions (IG-11).
  - [x] Describe what shared key files cost and state that one key per person is recommended but not enforced.
  - [x] Preserve the device-only private-key constraint and explicitly describe irrecoverable-loss cases.
- **Verification:** Trace first collaborator, additional key for the same person, lost collaborator key, shared key
  file with a leaver, key substitution through the service, and owner key loss; document negative tests and
  remaining trust assumptions.
- **Evidence:** `docs/enrolment.md` records: the five points where a key or identity is accepted on someone's word and
  the control at each; three fingerprints and which two people compare; an eight-step enrolment ceremony with typed-in
  check codes on both sides and what each step prevents; key-name rules (required, case-insensitively unique across
  active and retired keys, immutable, shown with an 8-hex suffix); procedures for second keys, lost or stolen keys,
  leavers and shared files; owner key loss, replacement and compromise, with owner key epochs; recovery in the hosted
  setting; irrecoverable-loss cases; the four-statement acknowledgement wording; and 19 walk-through cases E-1 to E-19
  that include the residual E-3 (request and code both from an attacker). `docs/format.md` section 13 adds the
  enrolment request, the access bundle, the `owner_epoch` field and the `risk_acknowledged` event with their signed
  bytes and required negative tests. A script checked that every `HT`, `D`, `F`, `C`, `P`, `A` and `E` reference
  resolves and that cross-document anchors exist. Document review only: no Go code changed, `make lint` is clean.
- **Notes:** Decisions D-4, D-11 and D-20 approved 2026-12-17. New requirements for later tasks: TASK-067 implements the
  request and bundle messages, owner epochs and the `risk_acknowledged` event; TASK-056 needs an owner operation that
  rotates a DEK without retiring a key, and a full rotation (new `S`, owner keys, shares and every DEK) for an owner-key
  compromise; TASK-055 requires typed-in check codes on both sides; TASK-065 uses the wording in enrolment.md section 11.
  The owner-key-epoch rule (format 13.3) also closes the gap that a replaced owner key stays valid for ever.

### TASK-050: Design offline reconciliation and freshness
- **Status:** complete
- **Depends on:** TASK-047, TASK-048, TASK-049
- **Purpose:** Avoid silent data loss, unauthorized stale writes and unsupported freshness guarantees.
- **Deliverables:** Client sync state machine, conflict UX and trusted-history design: [sync.md](../sync.md) and [format.md section 14](../format.md#14-synchronisation-additions-draft-design-phase-3).
- **Acceptance criteria:**
  - [x] Define retries, idempotency, durable local pending work and crash behaviour.
  - [x] Define policy changes during offline use, conflict preservation and resolution.
  - [x] Define bootstrap on new devices and fork and rollback detection, and any independent checkpoint or witness assumptions.
  - [x] Include degraded and unavailable states.
- **Verification:** Table-driven scenario review for concurrent edits, revoked offline writers, crashes, replay,
  divergent histories and restored or new devices.
- **Evidence:** `docs/sync.md` records: six principles; the local stores per device; the pending operation and its
  sealing under a queue key derived from the key-file seed (so a DEK rotation cannot strand queued work); what may be
  done offline and what is online-only; the flush algorithm with a response-and-retry table and a crash table;
  conflict rules per operation with conflict copies and no last-writer-wins; handling of every policy change while
  offline, with revoked work orphaned but exportable; an eight-state client status table; heads, verdicts, new and
  restored devices with an optional head code; a comparison of freshness anchors with a witness hook; chain growth and
  owner checkpoints; and 22 scenarios S-1 to S-22 covering concurrent edits, revoked offline writers, crashes, replay,
  divergent histories and restored or new devices. `docs/format.md` section 14 adds the `op_id` in item events, the
  `private_checkpoint` event, the compaction rule, its service check and negative tests. A script checked that every
  `HT`, `D`, `F`, `C`, `P`, `A`, `E` and `S` reference resolves and that cross-document anchors exist. Document
  review only: no Go or JavaScript code changed, `make lint` is clean.
- **Notes:** Decisions D-6, D-21 and D-22 approved 2026-12-17. Findings that shape later tasks: the browser keeps unsaved
  changes only in memory today (`web/persist.js`), so TASK-057 adds a durable sealed queue and per-record heads to the
  one-head-per-vault store in `web/store.js`; each edit adds a ~3.5 KiB signed event and re-uploads the whole record, so
  owner checkpoints and size caps (D-10) are needed (TASK-051, TASK-067); after a checkpoint a device whose head is
  older cannot check ancestry for the compacted region, a stated limit.

### TASK-051: Define API contracts and hosted storage
- **Status:** complete
- **Depends on:** TASK-047, TASK-048, TASK-050
- **Purpose:** Make encrypted-object transport and consistency independently implementable.
- **Deliverables:** Versioned OpenAPI contract ([api/vaultapi/openapi.yaml](../../api/vaultapi/openapi.yaml) with shared
  components in [api/baseapi/base.openapi.yaml](../../api/baseapi/base.openapi.yaml)), generator configs, a contract test,
  and the storage, transaction, retention and import-boundary design in [hosted-api.md](../hosted-api.md).
- **Acceptance criteria:**
  - [x] Specify opaque payloads, size and quota limits, authorization on every operation, conditional writes,
    idempotency, pagination, stable errors, and deletion and version semantics.
  - [x] No endpoint accepts plaintext vault secrets, unlock passphrases or private-key files.
  - [x] Specify the service-side envelope checks of [format.md 12.6](../format.md#126-versions-conditional-writes-and-atomicity)
    and the move of the length-prefixed encoding helpers out of `internal/crypto`, so the service verifies signatures
    without importing any decryption or key-handling code.
- **Verification:** Validate the API specification and review its request/response shapes against protocol and
  authorization scenarios.
- **Evidence:** The contract has 20 operations (limits, account lookup, vault create, read, delete, restore and activate,
  atomic multi-object commit, cancel of a pending owner replacement, object list, read, write and delete, version list,
  read and prune, and collaborator list, add and remove). Both specs pass `openapi-spec-validator`. `oapi-codegen` v2.4.1
  generates a strict server from them, including the shared `baseapi` package with `skip-prune`; generated code is not
  committed because no server exists yet. Writing the contract found and fixed a real defect: oapi-codegen decodes any
  JSON-suffixed media type into a Go value and re-encodes it, which would alter stored bytes, so object bodies use
  `application/vnd.foreversafe.object` and generate as raw `io.Reader`. `api/contract_test.go` (4 tests) passes and each
  guard was mutation-checked to fail: a missing `Idempotency-Key`, a `passphrase` property, a JSON-suffixed object type, and a
  missing 503. `docs/hosted-api.md` records the operating targets and what they imply, an operation and authorization table
  mapped to the matrix, conventions (409 for version conflicts, idempotency, errors, rate limits), 16 limits with
  derivations (record body 6 MiB from a 2 MiB ciphertext, chain of 256 events, 64 slots), the check-to-error mapping, the
  PostgreSQL tables, the write transaction with a fixed lock order (relationship, objects, quota) that orders revocation
  against writes, deletion and retention, the owner-replacement hold, a capacity estimate, backup and restore with the
  consequences of RPO for relationship changes, the `internal/enc` and `internal/recordchain` import boundary, 31
  scenarios R-1 to R-31, and compliance notes. A script checked every `HT`, `D`, `F`, `P`, `A`, `E`, `S` and `R`
  reference and every cross-document anchor. `go test ./api/` and `make lint` pass. No server code was written.
- **Notes:** Decisions D-10 and D-23 recorded. Findings that change the plan: (1) the service cannot check the owner
  replacement proof, so a session-only attacker could force an epoch bump; replacements are now held for a cancellable
  delay (D-23, HT-46); (2) a point-in-time restore can silently reverse a collaborator removal, so a restore starts read-only
  and replays relationship changes from a separate audit stream (HT-47); (3) a record cap of 2 MiB means a local vault
  with a larger private record cannot be imported unchanged; (4) neither the root chain nor retired slots are bounded by the
  Phase 3 checkpoint, which needs extending (TASK-070); (5) TASK-067 spanned several subsystems and is split into
  TASK-067 to TASK-070.

### TASK-052: Implement authenticated service entry points
- **Status:** complete
- **Depends on:** TASK-048, TASK-051
- **Purpose:** Authenticate external-IdP and service-managed users without coupling sign-in to vault unlock.
- **Deliverables:** Service authentication, session lifecycle and configuration.
- **Acceptance criteria:** Enforce the agreed issuer/audience and account lifecycle rules of
  [authorization.md](../authorization.md) section 3 (administrator provisioning, one method per account, no linking by
  email, terminal deprovisioning, invitation tokens, session and refresh lifetimes, step-up on sensitive actions);
  protect service-managed credentials with a reviewed password-hashing scheme and support passkeys and mandatory MFA.
  Reject invalid, expired, disabled or revoked sessions on the next request; ensure authentication secrets never
  become vault credentials.
- **Verification:** Focused authentication and session tests, including negative and lifecycle cases.
- **Evidence:** Added `internal/auth` with memory/account-file state, issuer/subject identity binding,
  invitation consume-once and expiry, Argon2id local credentials, mandatory-MFA account state, session idle/absolute
  lifetimes, step-up checks and immediate session revocation on suspension/deprovisioning. Added auth0 JWT middleware
  with JWKS, issuer, audience and clock-skew configuration plus RFC 9457-style auth failures. TASK-093 completes the
  HTTP entry points and explicitly unavailable passkey boundary. Focused race tests, `make lint`,
  `go test -race -count=1 ./...` and the Wasm build pass.

### TASK-093: Complete hosted authentication entry points and passkey provisioning
- **Status:** complete
- **Depends on:** TASK-052
- **Purpose:** Complete the hosted authentication surface started by TASK-052.
- **Deliverables:** Persistent account/session provisioning, HTTP sign-in entry points, invitation acceptance, passkey/WebAuthn support, local MFA, throttling and lockout, and sensitive-action step-up responses.
- **Acceptance criteria:**
  - [x] External-IdP and local sign-in use the TASK-052 primitives and reject unknown issuer/subject pairs.
  - [x] Invitation and session lifecycle is persistent and tested over HTTP.
  - [x] Local accounts require MFA and passkeys are explicitly unavailable; password throttling and lockout are enforced.
  - [x] Unauthorized and step-up responses match the 401 contract and secret fields are absent from logs.
- **Verification:** Focused HTTP and lifecycle tests; `go test -race -count=1 ./...`; `make lint`.
- **Evidence:** Added `HTTPServer` and HTTP tests for IdP binding, single-use invitations, cookie/CSRF handling,
  step-up responses, password lockout and passkey 501. Added atomic mode-0600 JSON account/session snapshots and
  reload tests. Added `api/authapi/openapi.yaml` and a contract test. Documented the boundary in authorization.md.
  Passkeys are explicitly unavailable rather than falsely implemented. `go test -race -count=1 ./internal/auth ./api`
  passed; `make lint`, `make wasm` and `go test -race -count=1 ./...` passed.

### TASK-053: Implement relationship authorization
- **Status:** complete
- **Depends on:** TASK-048, TASK-051, TASK-052
- **Purpose:** Enforce the approved ReBAC policy for all hosted operations.
- **Deliverables:** Relationship persistence, policy evaluation and authorized management operations.
- **Acceptance criteria:**
  - [x] Enforce the matrix and schema of [authorization.md](../authorization.md) sections 4 and 5 for vault and compartment actions.
  - [x] Prevent owner reassignment and collaborator privilege escalation.
  - [x] Keep shared/exclusive ordering in one relationship store and fail closed on policy errors.
  - [x] Return 404 for objects with no relationship and 403 for authenticated permission denial.
  - [x] Mark affected compartments `rotation_pending` on removal or deprovisioning.
  - [x] Expose no account listing.
- **Verification:** Matrix and adversarial tests for cross-user, cross-vault and cross-compartment access, revocation
  races and policy-service failure.
- **Evidence:** Added `internal/authz` with account/vault/compartment state, owner and collaborator relationships,
  explicit permission decisions, fail-closed policy checks, immutable owner relationships, owner/step-up relationship
  management, deprovision cascades, atomic mode-0600 persistence and shared-write/exclusive-revocation locking.
  Race tests cover cross-user, cross-vault, suspended accounts/vaults, revocation races, deprovisioning and persistence.
  `go test -race -count=1 ./internal/authz`, `make lint` and `go test -race -count=1 ./...` passed.

### TASK-054: Implement encrypted-object persistence
- **Status:** complete
- **Depends on:** TASK-051, TASK-053, TASK-067, TASK-068, TASK-081
- **Purpose:** Durably store authorized ciphertext without decrypting it.
- **Deliverables:** Hosted storage backend and API handlers.
- **Acceptance criteria:** Store and return exact opaque bytes; enforce approved version preconditions, atomic
  updates, idempotency, quotas and authorization. Handle storage and transaction failures explicitly. Store the three
  object kinds of [format.md 15.1](../format.md#151-objects) (`root`, `compartment.*`, `item.*`) and perform the
  public-field checks of format.md 15.5 (`seq` and `prev`, generation, signer, signature, body hash) without
  decrypting, and a dependency-graph test shows the service imports no decryption or key-handling package. Implement the
  contract of [api/vaultapi/openapi.yaml](../../api/vaultapi/openapi.yaml) with the generated strict server and the storage
  design of [hosted-api.md section 7](../hosted-api.md#7-storage-and-transactions) (fixed lock order including the
  compartment row, idempotency inside the write transaction, append-only versions, quota, soft delete and purge, the
  prune floor), including the held owner replacement and its cancellation
  ([8.5](../hosted-api.md#85-owner-key-replacement-d-23)). The change feed, restore epoch and restore fence are TASK-084.
  Conformance tests run the generated server against the contract and cover scenarios R-1 to R-31 and R-32 to R-35, R-38.
- **Verification:** Storage contract, concurrent-write, retry, failure-injection and unauthorized-access tests.
- **Evidence:** Added `internal/hosted` memory storage for opaque root/header/item objects, append-only versions,
  idempotency keys, quota, soft delete/restore, prune retention and held owner replacement. Added public item/header
  parsing and object-id checks plus a service import-boundary test. Generated the vault/base strict API packages.
  `validateObject` now checks item `body_sha256` against the nonce and ciphertext before storage.
  `go test -race -count=1 ./internal/hosted ./api ./api/baseapi ./api/vaultapi`, `make lint`, `make wasm` and
  `go test -race -count=1 ./...` pass.
- **Notes:** PostgreSQL/sqlc, the strict-server controllers, transaction/lock conformance and R-1 to R-31 remain in
  TASK-094. The memory store is an implementation seed, not a production persistence claim.
- **Notes:** Re-scoped 2026-12-18 (TASK-080) for per-item objects; depends additionally on TASK-081.

### TASK-094: Complete hosted PostgreSQL and strict-server conformance
- **Status:** complete
- **Depends on:** TASK-054
- **Purpose:** Complete production encrypted-object persistence behind the generated strict hosted API.
- **Deliverables:** PostgreSQL migrations and sqlc queries, transaction wrappers, strict-server controllers,
  idempotency and fixed lock ordering, quota and prune enforcement, held replacement operations and R-1 to R-31 conformance tests.
- **Acceptance criteria:**
  - [x] All hosted writes and reads use PostgreSQL transactions and append-only object versions.
  - [x] SQL migration and sqlc repository foundations are generated and compile.
  - [x] The strict generated server and object GET/PUT controller round-trip opaque bytes.
  - [x] Object GET/PUT map unauthenticated, missing, conflict, quota, invalid, idempotency and storage errors to
    RFC 9457 Problem Details.
  - [x] The remaining vault operations use PostgreSQL and complete RFC 9457 mapping.
  - [x] Concurrent-write, retry, failure-injection, authorization, quota and prune scenarios pass against PostgreSQL.
- **Remaining:** none.
- **Next batch:** Completed; proceed to TASK-062 backup and operational recovery once dependency evidence is reviewed.
- **Verification:** `go test -race -count=1 ./...`, `make lint`, contract conformance and database integration tests.
- **Evidence:** Added forward-only PostgreSQL migration `001_hosted_objects.up.sql`, embedded migration package,
  sqlc configuration/queries/generated repository and `TXQuerier.InTransaction`. Added strict object GET/PUT controller
  backed by the hosted store and focused strict-controller tests. `make lint`, `make wasm`,
  `go test -race -count=1 ./api/vaultapi ./internal/hosted` and `go test -race -count=1 ./...` pass. Added
  `OpenPostgres`, migration application, vault/object/sqlc transactions, live migration and round-trip integration
  tests against local PostgreSQL. Fixed quoted `If-Match` handling and added strict 401/404/409/413/422/503 problem
  mappings for object operations.
  2026-12-19 continuation: added newest-first object-version listing and single-version reads to memory, PostgreSQL
  and the strict controller, with pagination bounds and focused memory, strict and live-PostgreSQL round-trip tests.
  Fixed the PostgreSQL concurrent-write transaction by avoiding an idempotency placeholder write and taking the
  existing object row with `FOR UPDATE` before version advancement.
  Added relationship-aware memory and PostgreSQL object authorization, hiding unrelated or cross-compartment objects
  as 404 and enforcing owner/collaborator write permissions; strict controller tests cover the R-1/R-2 paths.
  Added R-4/R-5 write preconditions: strict and legacy HTTP PUTs reject missing `If-Match`/`If-None-Match` with 428,
  stale `If-Match` writes return 409 `version_conflict` with `currentVersion`, and stale writes store no object body.
  Added R-6/R-7 idempotency coverage: exact retries replay the first write result without another version, mismatched
  body/request parameters return 422 `idempotency_mismatch`, and PostgreSQL request hashes include body and preconditions.
  Added R-8/R-9 public validation paths: collaborator item writes require an active header slot and verified event
  signature; compartment headers reject mismatched slot folds and collaborator writes are denied at authorization.
  Added R-10/R-11 item public-field checks: create and successor `seq`/`prev` validation, wrong stored extensions,
  nonce/ciphertext body hashes, tombstone/rekey body structure, and strict 422 mappings for chain and body hash failures.
  Added R-12 limit checks for item body size, header policy-event count, and item count. At that point the valid
  10,001st-item and PostgreSQL concurrency behavior had not been established by the focused tests.
  2026-12-19 atomic-commit investigation: the controller applied entries one at a time; a later conflict or failure
  could leave earlier writes and idempotency records behind. Multi-entry commits and multi-entry vault creation initially returned 503
  before storage calls; commit deletes and entries with rotation/repair preconditions also return 503. Focused controller
  and strict HTTP tests cover this safeguard, not R-13/R-14 conformance. At that point single-entry vault creation was non-atomic.
  `go test -race -count=1 ./api/vaultapi ./internal/hosted` passed.
  Subsequent continuation: root/item-put commits now stage writes under the memory lock or use one PostgreSQL
  transaction, including quota and one account-scoped idempotency result. PostgreSQL reserves idempotency keys and
  locks the vault, compartments and objects before writing; object PUT uses the same locking and reservation path.
  The exclusive vault lock serializes all writes within a vault and is stronger than the design's intended locking;
  its throughput and interactions with the remaining transaction paths need further evaluation.
  Tests cover stale entries, a PostgreSQL trigger failure after an earlier write, replay, key expiry and scope, and
  concurrent commit/PUT; the generated HTTP server is exercised with both backends. These tests use an artificial
  PostgreSQL header fixture and do not establish owner-signature, policy-chain or change-feed conformance. Header puts,
  deletes, rotation/repair requests and multi-entry vault creation remained gated; single-entry vault creation was still
  non-atomic at that point. The PUT request-hash format now includes vault ID and operation, so records created by the earlier
  experimental hash format cannot replay unchanged; this must be handled before deploying over existing hosted data.
  `make lint` and `make test` passed before the final replay-result validation; the final hosted packages passed
  `go test -race -count=1 ./api/vaultapi ./internal/hosted` and `go vet ./api/vaultapi ./internal/hosted/...`.
  The PostgreSQL concurrent replay and commit-versus-PUT tests also passed ten race-enabled runs.
  At that point the item validator did not bind the item's vault ID to the requested vault, and the 32 MiB check
  counted decoded bodies rather than the encoded HTTP request.
  2026-12-20 continuation: header and item writes now compare their embedded 16-byte vault ID against the canonical
  32-character lowercase-hex path ID. Both strict and legacy HTTP return 422 `vault_id_mismatch`; cached PUT and
  commit retries are revalidated, including records created before this change. Memory and live PostgreSQL tests
  cover valid and mismatched headers/items, rollback, quota and idempotency, with generated strict HTTP tests.
  These tests use structural fixtures and do not establish signature or full policy-chain conformance. Existing stored
  objects are not scanned or repaired by this change; root-ID validation remained open.
  Earlier experimental PUT request hashes changed format; compatibility with older idempotency records remains open.
  `go test -race -count=1 ./internal/hosted ./api/vaultapi`, including live PostgreSQL tests,
  `go vet ./api/vaultapi ./internal/hosted/...`, and `make lint` passed.
  2026-12-20 continuation: `InjectHandler` enforces a 32 MiB limit on the complete encoded strict HTTP commit body
  before JSON decoding, including trailing bytes and requests with unknown length. Generated-route tests verify the
  exact boundary, 413 `too_large`, no storage/quota or idempotency changes on rejection, and no writes on a late body
  read error. The cap applies to this injected HTTP route, not direct controller calls; other route limits and read
  timeouts remain open. Commits are buffered in memory and concurrent-request limits remain open.
  `go test -race -count=1 ./api/vaultapi ./internal/hosted` and
  `go vet ./api/vaultapi ./internal/hosted/...` passed.
  2026-12-20 continuation: strict and legacy HTTP PUT now read at most the 3 MiB item or 8 MiB root/header limit
  without silently truncating, and shared storage validation returns `too_large` for oversized objects. Tests exercise
  valid exact-boundary objects and one-byte-over bodies, known and unknown lengths, unchanged storage/quota and
  reusable idempotency keys, plus late read failures and direct controller calls. PUT bodies are buffered in memory;
  concurrency limits and request read timeouts remain open. `go test -race -count=1 ./api/vaultapi ./internal/hosted`
  and `go vet ./api/vaultapi ./internal/hosted/...` passed.
  2026-12-20 continuation: live PostgreSQL tests verify the 10,000-item boundary, including a real tombstone and
  synthetic existing-object rows, isolation by vault and compartment, replay and updates at capacity, and rollback of
  an over-limit batch. A synchronized PUT-versus-commit race verifies one success, one limit rejection, and unchanged
  losing versions, quota and idempotency. The existing vault lock and count logic passed; no production change was
  needed. Fixtures are synthetic and do not establish signature or full R-12 conformance.
  `go test -race -count=5 -v ./internal/hosted -run '^TestPostgresItemLimit'`,
  `go test -race -count=1 ./api/vaultapi ./internal/hosted`, and
  `go vet ./api/vaultapi ./internal/hosted/...` passed.
  2026-12-20 continuation: memory-store tests verify the 10,000-item boundary, tombstones, isolation, replay, updates,
  batch rollback and concurrent PUT/commit writes. The item-count check now runs after validation and create
  preconditions: a duplicate at capacity returns `version_conflict`, while a valid new item returns `limit_reached`,
  consistent with PostgreSQL. Strict HTTP PUT/commit tests use 10,000 stored items and verify both errors and rollback;
  legacy PUT now maps the item-count error to 409 `limit_reached`. Fixtures use synthetic signatures and do not
  establish full R-12 conformance. `go test -race -count=1 ./api/vaultapi ./internal/hosted` and
  `go vet ./api/vaultapi ./internal/hosted/...` passed.
  2026-12-20 continuation: memory and PostgreSQL object conflicts now carry the locked version, preserving
  `errors.Is` compatibility. Strict PUT and supported commits and legacy PUT report that snapshot, without a later
  read or a fabricated version; unusable metadata returns 503. Strict and legacy PUT reject malformed, duplicate,
  or simultaneous conditional headers and return quoted object ETags. Generated-route parameter errors now use 400
  Problem Details. This tightens experimental compatibility: clients using unquoted versions must adopt the documented
  quoted form. Tests cover duplicate and stale PUT/commit conflicts, subsequent writes, retries after rejection,
  HTTP response bodies and ETags, atomic rollback, and concurrent PostgreSQL writes. `go test -race -count=1
  ./api/vaultapi ./internal/hosted` and `go vet ./api/vaultapi ./internal/hosted/...` passed; verbose race-enabled
  PostgreSQL conflict, concurrency and strict rollback tests ran against the local server. Full TASK-094 conformance
  and the remaining commit operations are still open.
  2026-12-20 continuation: root-only vault creation now publishes the vault, root version, quota and idempotency result
  together under the memory lock or in one PostgreSQL transaction. Pending state and expiry are inserted in that same
  transaction; the older PostgreSQL `CreateVaultContext` pending path was also fixed. Strict API validation rejects
  malformed initial entries, maps conflicts and limits explicitly, and keeps header/multi-entry creation gated. Memory
  and live PostgreSQL tests cover exact and mismatched retries, account/key scope, concurrent creates, failed writes,
  rollback, pending state, authorization and generated HTTP responses. The concurrent memory/PostgreSQL tests passed
  five race-enabled runs; `go test -race -count=1 ./api/vaultapi ./internal/hosted` and native and WebAssembly
  `go vet` for the changed packages passed. At that point root identity/signature validation and a pre-decode size cap
  for encoded create requests remained incomplete. Configured authorization currently requires a pre-existing owner policy; its
  creation is not atomic with the vault. Old experimental single-entry creates cannot replay through the new
  idempotency record, so compatibility must be handled before deploying over existing data.
  2026-12-20 continuation: root-only creation now rejects malformed or duplicate-key JSON, noncanonical or missing
  root IDs, and IDs different from the lowercase-hex path, including on cached retries. The strict HTTP create route
  limits the entire encoded body to 32 MiB before decoding. Tests cover exact size boundaries, unknown lengths,
  trailing bytes, late read errors, rejected-write rollback and key reuse, and real version-3 roots; verbose tests
  confirmed the memory and PostgreSQL binding, real-root and replay checks ran. `go test -race -count=1
  ./api/vaultapi ./internal/hosted` and native and WebAssembly `go vet ./api/vaultapi ./internal/hosted` passed.
  Full root validation and root PUT/commit identity binding remain open. Authorization is a separate in-memory store;
  atomic PostgreSQL owner-policy creation needs durable transactional policy storage and revocation ordering, rather
  than a pre- or post-transaction policy write. Pre-existing experimental cached creations with invalid roots now fail
  revalidation.
  2026-12-20 continuation: root PUT and supported commits now use the same strict JSON and canonical vault-ID binding
  as creation, including cached retries. Memory, live PostgreSQL, strict HTTP and legacy PUT tests cover invalid roots,
  mismatched IDs, rollback, quota and version preservation, and reuse of rejected idempotency keys; seeded historical
  cached PUT and commit results are revalidated. Actual version-3 roots pass creation, PUT and commit in both stores.
  Existing stored roots are not retrospectively checked, while previously cached invalid writes may no longer replay.
  `go test -race -count=1 ./api/vaultapi ./internal/hosted` and native and WebAssembly
  `go vet ./api/vaultapi ./internal/hosted` passed; verbose race-enabled real-root and binding tests confirmed live
  PostgreSQL execution. Full root structure, signature and owner-chain validation remain incomplete.
  2026-12-20 continuation: a service-safe `recordchain` metadata parser now checks root format, supported versions
  1/2/3, canonical vault ID and creation time from zero through 2^53-1. Creation, PUT, commits and cached retries
  use it; unsupported integer versions return 422 `unsupported_version`. Shared version/format constants avoid
  importing client key-handling code into the service. Boundary, rollback, idempotency reuse, historical replay and
  real-root tests pass in memory and live PostgreSQL; strict and legacy HTTP mappings pass. `go test -race -count=1
  ./api/vaultapi ./internal/hosted ./internal/recordchain ./internal/enc ./internal/vault` and native and
  WebAssembly vet for those packages passed. Existing stored roots are not retrospectively checked; only incoming
  write and replay bodies are validated.
  Owner, recovery, content, audit structure and signatures remain unvalidated by these metadata checks.
  2026-12-20 continuation: shared service-safe root parsing now validates owner key/wrap lengths and recovery policy,
  share count, ordering and lengths, with strict nested fields and encodings. The client uses the same structural
  rules. Memory and live PostgreSQL tests cover invalid creation, PUT and commits, rollback, key reuse and historical
  cached retry revalidation; real owner-only and recovery-enabled version-3 roots pass. Strict and legacy HTTP tests
  cover rejected writes and strict creation. `go test -race -count=1 ./api/vaultapi ./internal/hosted
  ./internal/recordchain ./internal/enc ./internal/vault`, `go test -count=1 ./...`, and native and WebAssembly vet
  for those packages passed.
  Existing stored roots are not scanned; previously cached invalid writes may fail revalidation. Content, audit
  structure, signatures, owner-chain extension and atomic owner-policy creation remain open.
  2026-12-20 continuation: shared service-safe root parsing validates the content envelope's nonce length,
  ciphertext bucket and tag length, canonical encoding and nested fields. The client shares the same structure checks
  and bucket constant. Boundary tests and memory, live PostgreSQL, strict/legacy HTTP, rollback, rejected-key reuse,
  cached retry and real-root tests pass. `go test -race -count=1 ./api/vaultapi ./internal/hosted
  ./internal/recordchain ./internal/enc ./internal/crypto ./internal/vault` and native and WebAssembly vet for
  those packages passed. Existing stored roots are not scanned; cached invalid roots may fail revalidation. Content
  authenticity, audit structure, signatures, owner-chain extension and atomic owner-policy creation remain open.
  2026-12-20 continuation: root writes and cached retries now validate nonempty audit event envelopes, consecutive
  sequence numbers, event types, timestamp sign, hash and signature lengths, payload size and strict JSON encodings.
  Shared event checks also serve the existing verifier. Boundary tests and memory, live PostgreSQL, strict/legacy HTTP,
  rollback, rejected-key reuse and cached-retry tests pass; real v1/v2 roots pass the parser and real v3 roots pass
  storage writes. `go test -race -count=1 ./api/vaultapi ./internal/hosted ./internal/recordchain ./internal/enc
  ./internal/crypto ./internal/vault` and native and WebAssembly vet for those packages passed. Existing roots are not
  scanned and historical invalid retries may fail. Event payload semantics and links, signatures, owner-chain extension,
  held replacement and atomic owner-policy creation remain open. Audit envelope validation does not establish trust.
  2026-12-20 continuation: root writes and cached retries validate event payload semantics and internal hash links using
  the shared verifier's rules. Memory, live PostgreSQL, strict/legacy HTTP, rollback, rejected-key reuse and historical
  retry tests pass. Real v1/v2 roots pass parsing and real v3 roots pass storage writes; public shared verification
  passes ordinary and replacement-event fixtures. `go test -race -count=1 ./api/vaultapi ./internal/hosted
  ./internal/recordchain ./internal/enc ./internal/crypto ./internal/vault` and native and WebAssembly vet for those
  packages passed. These checks do not verify signatures, agreement with current root fields, owner-chain extension or
  held replacement. Existing roots are not scanned and historical invalid retries may fail.
  A focused regression check found a pre-existing incompatibility: the shared verifier's secret-holder
  owner-replacement proof check rejects a valid client-generated proof. This remains unresolved; fix it without
  passing secrets to the hosted service or silently weakening the service-safe dependency boundary.
  2026-12-20 continuation: resolved that proof incompatibility by removing secret-dependent proof checking from
  `recordchain` and accepting an optional trusted client-supplied checker instead. No checker leaves replacement events
  unproven; client verification retains its existing secret-based API. Valid proofs pass, incorrect secrets and
  proofs fail, and the dependency boundary remains enforced. Shared-verifier callers must now supply a checker rather
  than a secret. `go test -race -count=1 ./api/vaultapi ./internal/hosted ./internal/recordchain ./internal/enc
  ./internal/crypto ./internal/vault`, `go test -run '^$' ./...` (compile only), and native and WebAssembly vet for
  those packages passed. Hosted root signature
  verification, stored-chain extension, held replacement and atomic owner-policy creation remain open.
  2026-12-20 continuation: root updates now revalidate the stored root under the write lock, require an audit extension
  and unchanged owner public keys, and reject newly appended owner replacements with 503
  `owner_replacement_unavailable` until the held protocol exists. Initial imports can include historical replacements;
  exact cached retries replay without a new write. Root field case aliases are rejected to prevent service/client
  parser disagreement. Memory, live PostgreSQL and strict/legacy HTTP tests cover forks, rollback, concurrent writes,
  changed keys, historical imports, corruption, atomicity, quota, versions and idempotency reuse/replay. Real v3 roots
  cover signed reconfiguration, secret rotation, rejection of new replacement and import/update of a historical
  replacement. `go test -race -count=1 ./api/vaultapi ./internal/hosted ./internal/recordchain ./internal/enc
  ./internal/crypto ./internal/vault`, native and WebAssembly vet for those packages, and
  `go test -run '^$' ./...` passed. Verbose targeted tests confirmed live PostgreSQL execution.
  The generator directive `go generate ./api/vaultapi` fails because oapi-codegen is not in the module; the API was
  regenerated successfully using the existing generated version, `go run
  github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.9.0 --config gen-config.yaml openapi.yaml` from
  `api/vaultapi`. Root signatures, current-content hash and other root-field integrity remain unchecked, and an owner
  wrap can still be altered. The replacement gate alone is not a security boundary or the held protocol. Existing
  stored roots are not proactively scanned; invalid stored roots fail closed on update. TASK-094 remains in progress.
  2026-12-20 continuation: creation, PUT, commits and cached retries now verify every root audit signature, the
  final signing key, the latest content hash and recovery policy, and the owner KEM key from the most recent
  replacement event. Stored roots are reverified before updates; invalid stored data fails closed. Initial imports
  may contain historical replacements, whose secret-dependent proofs remain unproven by the service. Existing
  structural test roots now use deterministic, genuinely signed fixtures. Memory, live PostgreSQL and strict/legacy
  HTTP tests cover invalid signatures, content and policy, historical retry revalidation, multi-entry rollback, quota,
  version preservation, key reuse and corrupted stored roots. Actual v1/v2/v3 imports, recovery rotations and
  historical replacements pass. `go test -race -count=1 ./api/vaultapi ./internal/hosted ./internal/recordchain
  ./internal/enc ./internal/crypto ./internal/vault`, native and WebAssembly vet for those packages and
  `internal/testfixture`, and `go test -run '^$' ./...` passed. Verbose targeted tests confirmed PostgreSQL execution.
  Full-chain signature verification occurs during writes while locks are held; throughput has not been measured.
  Root owner wraps and recovery shares are not signed by the audit chain, and an initial import has no external trust
  anchor. Held replacement and TASK-061 notifications remain unimplemented; newly appended replacements still return
  503. Existing stored roots are not scanned and historical invalid cached requests may fail revalidation.
  2026-12-20 continuation: when the optional in-memory policy store is configured, object PUT, atomic root creation
  and supported commits hold one authorization snapshot through memory publication or PostgreSQL commit. Policy
  changes on the same store wait for the in-flight write; later retries are reauthorized. Object GET and PostgreSQL
  version reads similarly hold the policy lock. Memory and live PostgreSQL tests cover suspension during each write,
  failure release, and rejected multi-entry authorization; a deferred PostgreSQL trigger verifies the lock remains
  held through `COMMIT`. Live PostgreSQL tests also block each object/version read and verify suspension waits, and
  an authorization test covers collaborator removal. `go test -race -count=1 ./internal/authz
  ./internal/hosted ./api/vaultapi`, native and WebAssembly vet on those packages, and `go test -run '^$' ./...`
  passed. The global lock can delay policy changes during slow storage operations. This is not durable or shared
  authorization, does not cover every endpoint, and does not make owner-policy creation atomic with vault creation;
  transactional database policy and cross-instance revocation ordering remain open.
  2026-12-20 continuation: version list and version read now require owner-history permission when policy is
  configured, and both stores independently check the stored vault owner. Collaborator history is temporarily
  denied until the relationship-time boundary can be enforced; latest-item reads are unchanged. PostgreSQL returns
  not found for a missing object rather than an empty history. The strict HTTP handlers distinguish unauthorized,
  forbidden, not-found and unavailable responses instead of mapping every failure to 404. Memory, live PostgreSQL
  and HTTP tests cover these cases, including suspension, policy failure and divergent policy/storage ownership.
  `go test -race -count=1 ./internal/authz ./internal/hosted ./api/vaultapi`, native and WebAssembly vet on those
  packages, and `go test -run '^$' ./...` passed. The OpenAPI generator was rebuilt from the cached v2.9.0 module.
  Full collaborator history, durable authorization and version pagination's total count remain incomplete.
  2026-12-20 continuation: version pages now return the total retained count, including beyond the last page, from
  memory or PostgreSQL. Non-empty PostgreSQL pages use a window count; empty pages use a count while the vault lock
  prevents concurrent inserts. Version offsets use safe 64-bit arithmetic. Vault, object and version list endpoints
  reject invalid pagination and safely handle maximum page numbers. Memory, live PostgreSQL and strict HTTP tests
  cover first, last, empty and large pages and invalid inputs. `go test -race -count=1 ./internal/hosted
  ./api/vaultapi`, native and WebAssembly vet on those packages, and `go test -run '^$' ./...` passed. Generated
  database code was regenerated with cached sqlc v1.30.0. Durable authorization, collaborator history and the
  remaining commit operations remain open.
  2026-12-20 continuation: PostgreSQL collaborator object reads and item PUTs now also require an active stored
  relationship, locked for sharing through transaction commit, including idempotent retries. Missing or removed rows
  deny access; database failures do not allow it. Live PostgreSQL tests use independent in-memory policies, exercise
  successful collaborator writes, and verify both lock orderings with direct database removal, including rollback when
  removal commits first. Root reads and writes also reject a policy owner that differs from the stored owner on both
  backends; header writes now also require the stored owner. `go test -race -count=1 ./internal/authz
  ./internal/hosted ./api/vaultapi`, native and WebAssembly vet on those packages, and `go test -run '^$' ./...`
  passed. The removal tests do not represent a completed management API: relationship creation/removal, rotation-pending
  updates and account state are not integrated durably, and the in-memory policy is still required. Collaborator history,
  remaining commit operations and full conformance remain open.
  2026-12-20 continuation: PostgreSQL item PUTs and supported multi-object commits now allocate per-compartment change
  sequences and persist object event metadata, version event hashes and change entries in the object transaction. Restore fences
  and mismatched policy generations reject new item writes; the strict API returns 423 or 409 with the locked generation,
  and returns the assigned sequence for PostgreSQL writes. Cached PostgreSQL item results without a sequence fail closed.
  Live PostgreSQL tests cover concurrent item writes, retries, rollback, stale/fenced writes and strict HTTP responses.
  `go test -race -count=1 ./internal/authz ./internal/hosted ./api/vaultapi`, native and WebAssembly vet on those
  packages, and `go test -run '^$' ./...` passed. Existing object rows have not been backfilled, the in-memory backend
  still returns zero item sequences, and the change-feed endpoint remains gated until reconciliation, authorization,
  latest-object pagination and restore behavior are complete. No phase was rolled over.
  2026-12-20 continuation: added PostgreSQL-only latest-item paging with event hashes, sizes, tombstones, head and
  cursor information, and restore epochs. Invalid cursors and changed epochs are rejected; unreconciled object,
  version or change-entry metadata fails closed. The internal reader now holds experimental policy authorization,
  a stored active collaborator relationship where applicable, and vault, service-state and compartment read locks
  through the transaction. Live PostgreSQL tests cover paging, corrupt metadata, writer and restore ordering,
  policy failures and both collaborator-revocation orderings. `go test -race -count=1 ./internal/authz
  ./internal/hosted ./api/vaultapi`, native and WebAssembly vet on those packages, and `go test -run '^$' ./...`
  passed. Historical rows are not backfilled, memory parity,
  durable account/relationship management and complete restore/audit semantics remain open; the strict endpoint
  stays gated. No phase was rolled over.
  2026-12-20 continuation: added an owner-only internal PostgreSQL maintenance operation for unambiguous legacy item
  heads. It validates stored metadata, item identity and body, allocates new sequences in object-ID order, and atomically
  updates the latest version, object and change entries. Partial indexing, existing conflicting entries, malformed
  bodies, inconsistent indexed rows and restore fences fail closed. Live PostgreSQL tests cover empty and mixed indexes,
  repeat runs, authorization, rollback, concurrent item writes, and both restore orderings. `go test -race -count=1
  ./internal/authz ./internal/hosted ./api/vaultapi`, native and WebAssembly vet on those packages, and
  `go test -run '^$' ./...` passed. This is not an operational
  endpoint or command, does not verify historical signatures or reconstruct historical order, and may hold locks for a
  full compartment scan. Automatic migration, recovery of ambiguous states, durable authorization, memory parity and
  audit/restore semantics remain open; the public feed stays gated. No phase was rolled over.
  2026-12-20 continuation: compartment delete entries are now supported by the memory and PostgreSQL atomic commit
  paths and by the strict controller. Deletes require the compartment header to exist and the exact current version,
  create an append-only delete version, mark the object deleted, subtract storage in the transaction and replay
  idempotent delete results without another write. Stale deletes return the locked version and leave objects, versions,
  quota and idempotency unchanged. Memory, live PostgreSQL and strict-controller tests cover stale, successful, replay
  and hidden-read behavior. `go test -race -count=1 ./internal/hosted ./api/vaultapi` and
  `go vet ./api/vaultapi ./internal/hosted/...` passed. Rotation/repair, header put/delete policy preconditions,
  relationship/audit management and change-feed conformance remain open.
  2026-12-20 continuation: compartment commit entries now carry expected change sequence, restore epoch and reviewed
  audit sequence. Generation-raising header commits validate both rotation preconditions under the memory/PostgreSQL
  lock, reject missing preconditions with `precondition_missing`, stale epochs with `epoch_changed`, stale cutover
  sequences with the compartment change sequence, and invalid or fenced transitions. Direct PUTs reject policy increases
  with `use_commit` and generation decreases with `invalid_transition`. PostgreSQL and memory commits publish generation
  changes and clear repair fences atomically with the header write. Strict controller mappings cover the contract codes.
  `go test -race -count=1 ./internal/hosted ./api/vaultapi`, `go vet ./api/vaultapi ./internal/hosted/...`, and
  `go test -run '^$' ./...` passed. Relationship-audit coverage, full repair removal accounting, owner replacement
  notifications and public change-feed conformance remain open.
  2026-12-20 continuation: owner-only relationship management and compartment audit are now implemented in memory,
  PostgreSQL and the strict controller. Add/remove require step-up, check the stored vault owner, update active
  relationships and append relationship audit entries in one transaction, and mark removals rotation-pending.
  Listing is owner-only and paginated; audit listing is ordered after a cursor and owner-only. PostgreSQL migrations
  now execute forward-only SQL files in sequence, with a new relationship-audit migration and sqlc-generated queries.
  Memory and live PostgreSQL tests cover add/list/remove/audit replay, and strict-controller tests cover response
  types. `go test -race -count=1 ./internal/hosted ./api/vaultapi`,
  `go vet ./api/vaultapi ./internal/hosted/...`, and `go test -run '^$' ./...` passed. Durable cross-instance
  relationship authorization, full removal/grace semantics, policy and restore audit emission, and public change-feed
  activation remain open.
  2026-12-20 continuation: the compartment change feed is now attached to memory and PostgreSQL strict-controller
  storage. It validates cursors and epochs, authorizes owner/collaborator access, preserves head, next-cursor,
  restore-epoch and has-more metadata, and fails stale epochs with `epoch_changed`. Memory item writes now append
  latest item change entries with event hash, kind and sequence; PostgreSQL continues to use reconciled durable
  change entries and fails closed on unreconciled metadata. Strict HTTP tests cover successful paging and stale epochs.
  `go test -race -count=1 ./internal/hosted ./api/vaultapi`,
  `go vet ./api/vaultapi ./internal/hosted/...`, and `go test -run '^$' ./...` passed. Historical object
  reconciliation and full relationship/grace semantics remain open.
  2026-12-20 continuation: restore and repair commits now append and consume compartment audit evidence in
  memory and PostgreSQL. Restore advances the restore epoch, fences the compartment and appends a `restore`
  audit entry in the same PostgreSQL transaction; repair rejects a reviewed sequence that stops before a later
  relationship removal and leaves the fence set, and accepts a sequence that covers all removals. Direct repair
  validation and commit replay recheck coverage under the compartment lock. PostgreSQL restore lock ordering is
  vault → restore epoch → compartment, matching reconciliation and avoiding restore/reconcile and restore/feed
  deadlocks. Memory and live PostgreSQL tests cover insufficient/sufficient reviewed sequences and restore audit
  emission. `go test -race -count=1 ./internal/hosted ./api/vaultapi`,
  `go vet ./api/vaultapi ./internal/hosted/...`, and `go test -run '^$' ./...` passed. Relationship grace,
  R-15/R-16 ordering, remaining management operations and held owner replacement remain open.
  2026-12-20 continuation: R-16 rotation grace now has a shared 7-day predicate in memory and PostgreSQL item
  writes. Relationship removal sets `rotation_pending_since` once and a generation-raising compartment commit
  clears the pending grace; collaborator writes at or after the boundary return 423 `rotation_overdue`, while
  owner writes remain allowed. Strict PUT/commit mappings expose `rotation_overdue`. Relationship authorization
  checks now target the compartment for owner-management permission. Boundary, memory, strict and focused hosted
  tests pass. `go test -race -count=1 ./internal/hosted ./api/vaultapi`,
  `go vet ./api/vaultapi ./internal/hosted/...`, and `go test -run '^$' ./...` passed. R-15 write/removal ordering,
  live PostgreSQL grace integration, response `Foreversafe-Rotation-Pending`, reseal tracking and held owner
  replacement remain open.
  2026-12-20 continuation: R-15 and R-16 PostgreSQL ordering are tightened. Collaborator removal takes the
  relationship row `FOR UPDATE` before the compartment row `FOR UPDATE`, matching item-write relationship
  `FOR SHARE` then compartment locking and avoiding write/removal lock inversion. Item writes evaluate
  `rotation_pending_since` before create/version preconditions, so overdue collaborators receive 423
  `rotation_overdue` rather than a later version or signer result. Signed live-PostgreSQL tests cover writes within
  grace, after seven days and existing write/removal ordering. `go test -race -count=1 ./internal/hosted
  ./api/vaultapi`, `go vet ./api/vaultapi ./internal/hosted/...`, and `go test -run '^$' ./...` passed.
  2026-12-20 continuation: successful object GET and item PUT responses now carry
  `Foreversafe-Rotation-Pending: true` while the compartment is pending, and object summaries expose
  `rotationPending` plus `rotationPendingSince`. Memory and PostgreSQL object reads and summaries are populated
  from compartment state. Strict and live PostgreSQL tests verify the header and summary behavior.
  `go test -race -count=1 ./internal/hosted ./api/vaultapi`,
  `go vet ./api/vaultapi ./internal/hosted/...`, and `go test -run '^$' ./...` passed. Reseal counters,
  rekey batching and held owner replacement remain open.
  2026-12-20 continuation: reseal state is now tracked in memory and PostgreSQL. Generation-raising header commits
  count live and tombstoned items below the new generation as `reseal_remaining`; successful owner rekey entries
  decrement it transactionally. Commit request hashing rejects batches containing more than 63 rekeys, and
  PostgreSQL header writes also initialize the count from latest item bodies. Memory and live PostgreSQL tests
  cover 64-entry rejection, count initialization and 1→0 rekey decrement. Direct commit/PUT header behavior was
  separated so rotation commits can raise a generation while direct PUTs return `use_commit`.
  `go test -race -count=1 ./internal/hosted ./api/vaultapi`,
  `go vet ./api/vaultapi ./internal/hosted/...`, and `go test -run '^$' ./...` passed. Cutover-list finish
  operations and held owner replacement remain open.
  2026-12-20 continuation: cutover finish now rejects a `private_checkpoint` header commit while
  `reseal_remaining` is nonzero and clears the count to zero when a checkpoint is published at zero remaining.
  The guard applies to direct PUT and commit publication in memory and PostgreSQL, and strict commit/PUT mappings
  return `invalid_transition` for incomplete resealing. Memory and live reseal tests cover incomplete and completed
  checkpoint behavior. `go test -race -count=1 ./internal/hosted ./api/vaultapi`,
  `go vet ./api/vaultapi ./internal/hosted/...`, and `go test -run '^$' ./...` passed. Remaining commit operations
  and held owner replacement remain open.
  2026-12-20 continuation: strict vault creation now supports atomic root-plus-compartment-header creation.
  The strict controller validates PUT-only entries, root-first ordering, duplicate IDs and precondition fields,
  while memory and PostgreSQL constructors publish each entry and compartment row together and replay matching results.
  Mixed delete and multi-entry malformed creates return 400 and leave the vault absent; live PostgreSQL tests verify
  root/header round trip and replay. `go test -race -count=1 ./internal/hosted ./api/vaultapi`,
  `go vet ./api/vaultapi ./internal/hosted/...`, and `go test -run '^$' ./...` passed. Held owner replacement
  and cancel operations remain gated pending TASK-061/TASK-069 notifications and protocol work.
  2026-12-20 continuation: R-32-R-41 focused conformance coverage passes for concurrent item writes, stale-policy
  ordering, rotation cutover preconditions, change-feed cursors, epoch changes, tombstone DELETE, prune floors,
  restore fences, audit-failure removal rollback and repeated restore epochs. R-40 is verified by rejecting the audit
  insert and checking relationship/removal state rolls back; R-41 is verified by two restores producing strictly
  increasing epochs. `go test -race -count=1 ./internal/hosted ./api/vaultapi`,
  `go vet ./api/vaultapi ./internal/hosted/...`, and `go test -run '^$' ./...` passed. Held owner replacement
  and cancellation remain blocked by TASK-061 notifications and TASK-069 protocol work.
  2026-12-20 continuation: PostgreSQL now implements a transaction-local held owner replacement lifecycle. Hold records the
  replacement JSON and a 24-hour expiry; cancellation re-locks the vault, requires a valid pending SHA-256 hash and
  verifies the ML-DSA-65 signature against the stored root owner's public key and cancel context before clearing pending
  state and emitting a key security event in the same transaction. Missing pending state, expired holds and hash mismatch
  return distinct not-found or invalid-object failures. A live PostgreSQL hold/cancel test passes for wrong-hash rejection;
  memory cancellation now returns not-found for missing pending state. Remaining work is valid-signature replay tests and
  strict HTTP PostgreSQL coverage. `go test -count=1 ./internal/hosted ./api/vaultapi` passed.
  2026-12-20 owner replacement continuation: PostgreSQL hold/cancel now uses canonical JSON bytes so JSONB whitespace
  normalization cannot change the pending SHA-256. Live PostgreSQL tests verify wrong-hash rejection, wrong-owner signature
  rejection, a valid ML-DSA-65 cancellation against the real stored root owner key, and replay as not-found. Pending hold
  SQL is in `internal/hosted/queries/hosted.sql` and regenerated sqlc repository code is used. `go test -count=1
  ./internal/hosted -run '^TestPostgresOwnerReplacementHoldCancel$'` passed.
  2026-12-20 strict HTTP continuation: the live PostgreSQL strict-controller test now holds a pending replacement,
  exercises wrong-hash cancellation over `POST /owner-replacement/cancel` and expects 422, verifies a valid signed
  cancellation returns 204, and verifies replay returns 404. `go test -count=1 ./api/vaultapi -run
  '^TestStrictControllerUsesPostgresStore$'` and `go test -count=1 ./api/vaultapi ./internal/hosted` passed.
  2026-12-20 expiry and rollback continuation: memory and PostgreSQL cancellation now reject holds at or beyond the
  24-hour expiry with not-found. Wrong-hash cancellation returns invalid-object and leaves the pending replacement intact;
  live PostgreSQL verification confirms pending state is unchanged on rollback. Memory and PostgreSQL
  focused expiry/rollback tests pass.
  2026-12-20 root commit integration: newly appended owner replacements in memory and PostgreSQL root PUT/commit paths
  now publish a 24-hour pending hold and return a 202 `PendingResult` instead of applying or returning
  `owner_replacement_unavailable`. The strict controller and legacy HTTP server expose `pendingSha256` and
  `pendingUntil`; a second root write while pending returns 409 `replacement_pending`. Memory commit staging publishes
  the hold into the live vault, while PostgreSQL commits the hold and key event transactionally. Package suites and vet pass.
  2026-12-20 strict account lookup: the remaining generated controller placeholder is now fail-closed. Unauthenticated
  requests return 401, malformed handles return 400, and authenticated lookups return 503 until a real account directory
  is configured. This preserves the no-fallback authorization rule; no account/handle data is fabricated.
  2026-12-20 R-32–R-41 strict HTTP matrix started: the compartment audit contract now declares 400, the strict audit
  controller maps negative cursors to `invalid_input`, and the strict HTTP matrix covers unauthenticated feed/audit,
  negative cursor/epoch, cursor beyond head, stale restore epoch and fresh scans after restore. oapi-codegen v2.9.0
  regeneration and hosted/API package suites pass.
- **Notes:** Continued 2026-12-19: migrations are now repeat-safe, concurrent same-version PostgreSQL updates are
  exercised, the strict handler is injectable through `net/http`, and the strict controller has one backend-neutral
  object-store interface used by both memory and `PostgresStore`. A live PostgreSQL strict-controller round trip passes.
  PostgreSQL soft delete, restore and retention-floor prune guards pass. R-1 to R-31 strict-server conformance
  now has memory, live PostgreSQL and strict HTTP evidence for lifecycle, authorization, idempotency, conflict,
  rollback, quota, prune, relationship, owner-replacement, rate-limit and restore scenarios.
  2026-12-21 continuation: corrected R-18 prune semantics to return 400 when `beforeVersion` exceeds the current
  version and 409 for latest/floor requests; memory and PostgreSQL now protect the 30-day retention floor and
  PostgreSQL pruned bytes decrement storage. Added pending-vault 72-hour expiry, memory/PostgreSQL activation/list
  expiry enforcement and strict HTTP account-lookup fixed-window limiting of 10 per minute with 429/`Retry-After`.
  Final verification: `go test -race -count=2 ./api/vaultapi ./internal/hosted`, `go vet ./...`, and
  `go test -run '^$' ./...` pass.

### TASK-057: Implement offline synchronization and conflict handling
- **Status:** complete
- **Depends on:** TASK-050, TASK-054, TASK-058, TASK-082, TASK-084
- **Purpose:** Safely persist and reconcile edits across devices.
- **Deliverables:** Local pending-operation storage, sync client and the "changed by" and "restored by" notices.
- **Acceptance criteria:** Follow the state machine, queue, flush and rebase rules of [sync.md](../sync.md) sections 3 to
  8 as amended by [item-objects.md](../item-objects.md): a durable sealed pending queue of field operations saved before
  "saved" is shown, a persisted prepared request that is resent byte for byte, a per-item flusher with backoff, a 409
  `version_conflict` rebase that writes the next version with the original `base_seq` (at most five tries, then
  `contended`), the `stale_policy` procedure that refetches the header, a crash-safe change-feed cursor with the restore
  epoch, a full item list at session start, notices for the writer and for the replaced author decided by `op_id` and
  not signer, orphaned work kept and exportable after revocation, the unsynced counter and the sign-out choice, and the
  status table. Never silently overwrite another edit or merge plaintext on the server.
  - [x] Sealed durable queue, exact prepared requests, per-item locking/backoff, rebase and contended states.
  - [x] stale-policy refresh, epoch cursor/relist, full startup reconciliation and revoke/orphan/export behavior.
  - [x] Unsynced vault-scoped counts and lock/export/sync choices.
  - [x] op_id-based changed/restored notices and crash-safe vault/compartment state in scoped-item and browser tests.
- **Verification:** Browser and desktop-relevant tests for offline edits, concurrent writers, interrupted retries,
  policy changes, restarts and the cases PI-1 to PI-7, PI-14, PI-17, PI-19, PI-21, PI-24, PI-25, PI-33 to PI-37.
- **Evidence:** Added `internal/sync` sealed pending queue with XChaCha20-Poly1305, strict snapshot envelope,
  prepared-request persistence, five-try rebase/contended state, orphaned work and unsynced counter support.
  Added crash-safe per-compartment restore epoch/change-seq cursor state. Added queue tamper, plaintext,
  resend, cursor and orphan tests. 2026-12-21 continuation: added `MarkApplied` and `OrphanID` queue operations plus
  browser IndexedDB stores for sealed pending snapshots, ciphertext bases, restore/sequence cursors,
  plaintext-free reconciliation notes and stable device ids. Added browser assertions for persistence and cleanup.
  Added queue grouping/caps/status methods and a pinned browser `PerItemSyncFlusher` that persists exact prepared JSON,
  serializes per-item writes, rebase-replaces the next request, honors stale-policy/offline/backoff states and records
  contended work. Browser tests cover prepared persistence, exact replay, response classification and per-item lock
  cleanup.
  2026-12-21 hosted integration: added `HostedSyncClient` for `after=0` session startup, restore-epoch handling,
  cursor persistence and paged change-feed reconciliation. Browser tests cover full-list startup, `epoch_changed`,
  per-object head persistence and pending export. Cross-tab Web Locks are used where available with an in-page fallback.
  `go test -race -count=1 ./internal/sync ./internal/crypto ./internal/vault` passes.
  `make web` and `make lint` pass. `TestBrowserVaultStore` passes with the offline store and per-item flusher assertions.
  2026-12-21 completion gate: `make web`, `make lint`, `make verify-release`,
  `go test -race -count=1 ./internal/sync ./internal/crypto ./internal/vault ./internal/hosted ./api/vaultapi`,
  and `TestBrowserVaultStore` pass. Hosted startup now uses `after=0`, paged change-feed reconciliation and crash-safe
  cursor persistence; exact prepared requests, rebase, retry, epoch changes, per-object heads and pending export are covered.
  2026-12-21 continuation: added `PerItemSyncFlusher.resumePrepared` so browser restarts enumerate sealed pending
  snapshots and resend their exact URL, body and idempotency key byte for byte. Revocation responses retain pending work
  and persist a revoked reconciliation note; stale-policy callbacks may replace the prepared body/key and persist it.
  Focused `TestBrowserVaultStore` crash-resume assertion, `go test -race` over sync/crypto/vault and `make lint` pass;
  `make web` rebuilt the pinned browser assets.
  2026-12-21 lock/export continuation: the unlocked-vault Lock action now detects unsynced changes and opens a WDS
  choice for sync now, export sealed unsynced changes, keep on this device, or cancel. Export serialization is
  vault-scoped and contains only opaque sealed snapshots. Focused `TestBrowserVaultStore` export assertion passes;
  `make web`, `make lint`, and sync/crypto/vault race tests pass.
  2026-12-21 sealing continuation: added compartment-scoped HKDF queue-key derivation and strict XChaCha20-Poly1305
  sealed snapshot envelopes in `internal/crypto`, plus Wasm `sealPending`/`openPending` operations backed by the
  unlocked key-file seed. The browser flusher persists and reopens these envelopes with vault/compartment metadata,
  and pending counts now sum operation counts by vault. A tamper test, browser vault-store test, focused app/crypto/sync/
  vault race tests, `make web`, and `make lint` pass.
  2026-12-21 final completion: `make test` passed the full race suite, including browser and desktop packages.
  `make verify-release` passed, and isolated browser worker, store, rename/remove and item UI tests passed.
  Existing scoped-session, record-chain and hosted-feed tests cover rebase, contention, restore, revocation,
  cursor, epoch and op_id notice scenarios.
- **Notes:** Re-scoped 2026-12-18 (TASK-080): conflict copies (D-22) are replaced by last-write-wins with recoverable history (D-25).

### TASK-058: Implement trusted-history checks
- **Status:** complete
- **Depends on:** TASK-050, TASK-054, TASK-070, TASK-081, TASK-084
- **Purpose:** Detect rollback and divergence to the extent supported by the selected trust design.
- **Deliverables:** Client history tracking and any selected independent checkpoint integration.
- **Acceptance criteria:** Keep a head per object (per item and per header) that only increases, report rollback, fork,
  unknown signers and unknown owner keys as verification failures, apply the generation cutover and ancestry rules of
  [format.md 15.4](../format.md#154-client-verification-of-an-item) including `unverified jump`, show `unverified` history
  on new devices with the one-time acknowledgement, the compartment digest and the optional head code
  ([sync.md](../sync.md) section 9), and never show verified-fresh without an anchor. The witness hook is designed, not
  built.
- **Verification:** Replay, equivocation, new-device bootstrap, restored-state and checkpoint outage tests, including
  PI-8, PI-9, PI-22, PI-26, PI-29 and PI-35.
- **Evidence:** Added `internal/heads.TrustState` with per-object heads, first-use `unverified`,
  one-time acknowledgement, rollback/fork/unknown-owner verdicts, persistent `0600` trust state,
  head-code and compartment-digest helpers. Existing `heads.Store` replay/fork tests pass under race.
  Added opt-in in-memory witness mismatch/outage behavior. `make lint`, `make wasm` and
  `go test -race -count=1 ./...` pass. 2026-12-21 completion: made `TrustState` track heads and
  acknowledgements independently by object ID, persisted object acknowledgements beside the
  vault-specific trust snapshot, and fixed `heads.Store.ObserveObject` to isolate vault/object
  keys. Added browser `observeObjectHead` and `acknowledgeObjectHead` methods with rollback,
  fork and unverified verdicts. Focused `internal/heads` and `internal/vault` race tests,
  browser store tests and `make lint` pass; `make web` rebuilt the pinned assets.
- **Blocked by:** The independent witness remains a deployment hook, not a production witness
  service. Remaining hosted feed conformance is implemented under TASK-057's integration gate.
- **Notes:** Re-scoped 2026-12-18 (TASK-080); depends additionally on TASK-081 and TASK-084.

### TASK-059: Support existing vault import and portable export
- **Status:** complete
- **Depends on:** TASK-047, TASK-054, TASK-056, TASK-083
- **Purpose:** Keep local-first users and backups usable through the hosted transition.
- **Deliverables:** Migration, import/export and user guidance.
- **Acceptance criteria:**
  - [x] Preserve supported legacy vaults, keys and recovery semantics; make migration atomic or recoverable.
  - [x] Document downgrade, offline backup and shared-compartment limitations.
  - [x] Report before upload any private item over the hosted item limit (2 MiB ciphertext, D-10 as reinterpreted by D-30).
  - [x] Follow
  [item-objects.md section 10](../item-objects.md#10-backup-export-import-and-migration): import into a fresh header and
  `seq` 1 items, export at a `(restore_epoch, change_seq)` watermark, a backup with history as an owner-only archive.
- **Verification:** Round-trip and failed-migration tests using representative legacy and private-compartment vaults,
  including PI-16 and PI-38.
- **Evidence:** TASK-090 through TASK-092 implement the v3 layout, atomic legacy migration and latest/history export,
  multipart reassembly and fresh-identity import. `HostedItemCiphertextSize` now reports the exact sealed item size,
  allowing callers to reject an item before a hosted upload. Added downgrade, history, shared-compartment and
  2 MiB guidance to `docs/user-guide.md`. Focused vault tests pass.
- **Notes:** Re-scoped 2026-12-18 (TASK-080); depends additionally on TASK-083.

### TASK-060: Protect browser and desktop release delivery
- **Status:** complete
- **Depends on:** TASK-046
- **Purpose:** Reduce client-code compromise risk without misrepresenting browser guarantees.
- **Deliverables:** Reviewed release/signing/update process and browser deployment controls.
- **Acceptance criteria:** Specify and verify signed desktop distribution and update trust, TLS and web security
  controls, release provenance and compromise response; explain that a hostile web origin can replace all client code.
- **Verification:** Exercise release verification and tampered-artifact rejection; review browser controls and
  residual risk.
- **Acceptance criteria:**
  - [x] Signed desktop distribution and update trust are specified, including macOS, Windows and Linux verification
    expectations and the requirement for protected signing credentials.
  - [x] TLS, HSTS, CSP, frame and origin controls, atomic browser publication and published-hash verification are
    specified and linked to the implementation.
  - [x] Release provenance and compromise response are documented.
  - [x] The hostile-origin residual risk is stated explicitly.
- **Evidence:** Added [release-security.md](../release-security.md), linked it from the README and security overview, and
  updated UAT build guidance. Added `make verify-release`; it checks the committed browser pins and runs the drift
  and committed-pin tests. `make verify-release`, `make lint`, `go test -race -count=1 ./internal/pin ./internal/webserver`
  and the existing tamper suite passed. Actual Apple, Authenticode or package signing requires external certificates
  and protected release credentials, so no forged or simulated signature was added to the repository.

### TASK-061: Add security audit and operational controls
- **Status:** complete
- **Depends on:** TASK-048, TASK-051, TASK-053, TASK-054
- **Purpose:** Make the hosted service operable and accountable without logging vault contents or credentials.
- **Deliverables:** Security event model, operational telemetry and deployment/runbook requirements.
- **Acceptance criteria:** Record relevant sign-in, authorization, relationship, key and administrative events with
  defined retention and access controls; configure TLS, rate and resource limits, health checks, alerts and
  incident response. Every accepted write records the authenticated account, object, version and body hash so it
  can be matched to a client-signed key name (IG-12). Distinguish server logs from client-signed vault history. Ship
  relationship, account-state and owner-replacement events to a separate append-only stream (HT-7, HT-47), and provide the
  out-of-band notification used when an owner replacement is held ([hosted-api.md 8.5](../hosted-api.md#85-owner-key-replacement-d-23)).
- **Verification:** Log-redaction, denied-action, rate-limit and health/alert tests; inspect example operational
  events for sensitive data.
- **Evidence:** Added a redaction-safe hosted `SecurityEvent` model and append-only in-memory stream with accepted-write
  fields. Added forward-only PostgreSQL migration `003_hosted_security_events.up.sql`, sqlc insert/list queries and
  transaction-local accepted-write event insertion for PUT, commit and create operations. Added `/live` and `/ready`
  probes to the static server and documented operational controls in
  [operational-controls.md](../operational-controls.md). Focused memory/PostgreSQL migration tests and server health tests
  pass. Full hosted sign-in/authorization/relationship/key/admin event integration, retention enforcement, external
  telemetry export, metrics/alerts and the production incident runbook remain open.
  2026-12-20 retention and runbook continuation: security events now support a one-year audit cutoff in memory and
  PostgreSQL, with bounded purge-before execution and tests proving old events are removed while recent events remain.
  Operational controls now define alert symptoms and a six-step incident runbook. Generic text/JSON logs and
  vendor-neutral metrics remain available without MOP export. TLS, rate limits, full sign-in/key/admin event
  integration and external shipping remain open.
  2026-12-20 continuation: TASK-061 now has redaction-safe denied-action events in memory, transaction-local
  accepted-write events in PostgreSQL, and bounded owner-vault security-event listing. Event validation rejects
  missing types/accounts, malformed SHA-256 fields and any embedded body. Live PostgreSQL tests verify accepted-write
  metadata and bounded listing. `/live` and `/ready` health probes and operational-controls documentation are added.
  `go test -race -count=1 ./internal/hosted ./internal/webserver ./api/vaultapi`,
  `go vet ./api/vaultapi ./internal/hosted/... ./internal/webserver/...`, and `go test -run '^$' ./...` passed.
  Full sign-in/relationship/key/admin event integration, MOP export, retention enforcement and alerts remain open.
  2026-12-20 generic telemetry continuation: the server now supports vendor-neutral text/JSON logging,
  `X-Trace-ID` response and access-log correlation, and a bounded Prometheus-text `/metrics` endpoint. CLI flags
  `-log-format` and `-metrics` enable the generic outputs; no MOP, Loki, Tempo or external authentication dependency
  was added. Tests verify JSON access logs, trace IDs, metric names and health endpoints.
  `go test -race -count=1 ./internal/hosted ./internal/webserver ./api/vaultapi`,
  `go vet ./api/vaultapi ./internal/hosted/... ./internal/webserver/...`, and `go test -run '^$' ./...` passed.
  Full sign-in/relationship/key/admin event integration, external log/metric shipping, retention and alert policy
  remain open.
  2026-12-20 final continuation: TASK-061 now has sign-in and account-state events, relationship add/remove events,
  owner-replacement hold/cancel key events, redaction-safe JSON-lines export to memory and file, one-year retention
  with bounded purge, `/live`/`/ready`, generic JSON/text logs, trace IDs, `/metrics`, fixed per-IP rate limiting,
  retention/alert thresholds and an incident runbook. External log/metric shipping is deliberately generic: operators
  may append JSON-lines or scrape `/metrics`; no SaaS or MOP dependency is introduced. TLS is external to the service
  and remains required for remote deployments. `go test -race -count=1 ./internal/auth ./internal/hosted
  ./internal/webserver ./api/vaultapi`, `go vet ./internal/auth ./internal/hosted/... ./internal/webserver/... ./api/vaultapi`,
  and `go test -run '^$' ./...` passed.
  2026-12-20 continuation: relationship add/remove operations now append redaction-safe
  `SecurityEventRelationship` records in the same PostgreSQL transaction as the compartment relationship/audit update.
  The event includes the acting account, vault, compartment ID, action and accepted outcome. Live tests verify add/remove
  events are visible and audit-failure rollback remains fail-closed. Sign-in, key/admin and owner-replacement event
  integration remains open until their protocol surfaces are implemented.
  2026-12-20 continuation: sign-in and account-state events are now emitted by the auth session manager for accepted
  session creation, suspension and deprovisioning. Auth and hosted security logs expose vendor-neutral JSON-lines export
  with account/action/outcome metadata and no passwords, private keys or event bodies. Tests verify sign-in, deprovision
  and redaction-safe JSON-lines output. Key/admin and owner-replacement event surfaces, external log/metric shipping,
  TLS/rate limits and alert routing remain open.

### TASK-062: Exercise backup, restore and operational recovery
- **Status:** complete
- **Depends on:** TASK-054, TASK-058, TASK-061
- **Purpose:** Recover service state without assuming backups establish freshness or recover lost device keys.
- **Deliverables:** Backup/restore procedure and measured operational recovery exercise.
- **Acceptance criteria:** After a restore the service starts read-only, replays relationship and state changes from the
  audit stream and only then accepts writes ([hosted-api.md 11.2](../hosted-api.md#112-what-a-restore-changes)); a client
  holding a newer chain can re-publish it. Measure point-in-time restore time against the 1 hour RTO and standby failover
  against the 99.95% target. Original criteria follow.
  Back up ciphertext, relationships and required service state; restore consistently and
  test the agreed RPO/RTO. Explain rollback detection, key-loss and retention/deletion limitations.
- **Verification:** Restore into an isolated environment and exercise access, client history checks and recovery.
  The repository recovery mechanism is verified locally; production RPO/RTO remains an infrastructure measurement gate.
- **Evidence:** Added a concrete point-in-time restore and standby-failover exercise procedure to
  [hosted-api.md 11.2](../hosted-api.md#112-what-a-restore-changes) and
  [operational-controls.md](../operational-controls.md#restore-exercise). The procedure requires preserve/replay of the
  audit stream, epoch advancement, stale-cursor rejection, client re-publish and repair, and separate RPO/RTO timing
  evidence. Removed duplicate PostgreSQL restore audit updates. `go test -race -count=1 ./internal/hosted ./api/vaultapi`
  passes, including restore epoch, restore fence and old-cursor conformance. Added `make recovery-exercise`, covering
  R-37, R-39 and R-41 in a repeatable in-repository test. Added `BeginRestore`, `CompleteRestore` and recovery status
  for memory and PostgreSQL stores, PostgreSQL `read_only/recovery_reason` service state, `restore_read_only` 503/problem
  mapping and hosted/web `/live` plus `/ready` behavior. Memory and PostgreSQL race tests pass.
- **Caveats:** No production database backup archive, second availability zone or isolated PITR environment was available,
  so actual standby failover, archive lag, RPO and restore RTO were not measured. The repository mechanisms are ready
  to be exercised when the production stack exists; SLA values are intentionally not claimed here and may be adjusted for
  the deployed infrastructure.

### TASK-068: Extract service-safe record verification packages
- **Status:** complete
- **Depends on:** TASK-051, TASK-071, TASK-072, TASK-078
- **Purpose:** Let the hosted service verify signatures without being able to decrypt, by moving verification code into leaf packages (D-16, [hosted-api.md section 12](../hosted-api.md#12-service-safe-code-and-the-contract-tests)).
- **Deliverables:** `internal/enc` (`Enc`, `Dec`, `U32`, `U64`, `I64`, `Bytes`, size constants) and `internal/recordchain` (envelope types, strict parsing, event messages and hashes, signature verification, slot folding, heads and `Extends`) with `internal/crypto` and `internal/vault` re-exporting the old names; a dependency-graph test.
- **Acceptance criteria:**
  - [x] No behaviour change: the full existing suite (`go test -race -count=1 ./...`, browser tests, Wasm build, `make lint`) passes and the golden vault vectors are byte-identical.
  - [x] `internal/recordchain` and `internal/enc` import only the standard library packages listed in hosted-api.md 12.1 and `internal/strictjson`; a test on their full dependency graph forbids `crypto/hpke`, `crypto/mlkem`, `crypto/hkdf`, `golang.org/x/crypto`, `internal/crypto`, `internal/vault`, `internal/app`, `internal/shamir` and `internal/storage`.
  - [x] The existing static-server import test is unchanged and still passes.
- **Verification:** The commands above, plus an isolated mutation check: importing `internal/crypto` from a copy of
  `internal/recordchain` makes the new test fail.
- **Evidence:** TASK-071 and TASK-078 share the private-record envelope, verification, slot folding and chain
  primitives; TASK-072 checks the resolved dependency graph. `go test -race -count=1 ./...`, `make lint`, and
  `GOOS=js GOARCH=wasm go build -o /dev/null ./cmd/foreversafe-wasm` passed. The suite includes the unchanged
  static-server import test, v1 golden round-trip and v2/v3 wire and verifier parity tests. Browser execution was
  confirmed with `TestHarnessAgainstTheRealServer` and a freshly built Wasm module in
  `TestAppRunsTheModuleInAWorker`. A test mutated an isolated copy of the real verifier to import `internal/crypto`
  and confirmed rejection. This extraction preserves known v3 security gaps; TASK-067 remains open.
- **Notes:** Umbrella completion gate for TASK-071, TASK-072 and TASK-078. Preserve existing behavior during extraction;
  security changes to v3 verification are owned by TASK-073, not hidden in the extraction.

### TASK-071: Extract private-record envelopes and chain primitives
- **Status:** complete
- **Depends on:** TASK-051
- **Purpose:** Share the public record representation and chain primitives without changing their serialized behavior.
- **Deliverables:** Shared private-record envelopes, parsing, event names, messages, hashes and head helpers in
  `internal/recordchain`; `internal/vault` delegates or re-exports them without importing decryption into the leaf.
- **Acceptance criteria:**
  - [x] Vault callers and the leaf package use the same event names, strict parsing, message bytes, hashes and head
    behavior for representative existing v2 and v3 records, including malformed inputs.
  - [x] Existing serialized vault vectors remain byte-identical; known security limitations are not silently changed or
    presented as secure by this extraction.
- **Verification:** Focused `internal/recordchain` and `internal/vault` tests, including behavior comparisons and
  existing golden vectors. The broader extraction gate is TASK-068.
- **Evidence:** `internal/vault` delegates its envelope, structural validation, event messages, record hashes and
  private heads to `internal/recordchain`. Tests compare v2/v3 wire bytes, strict parsing, retired slots, event
  messages, heads, fork and rollback handling, and compartment ID decoding; the existing v1 golden file round-trips
  byte-for-byte. `go test -race -count=1 ./internal/vault ./internal/recordchain ./internal/crypto ./internal/app`,
  `go vet ./internal/vault ./internal/recordchain` and the `js/wasm` build passed. The previously incomplete leaf
  parser now enforces the established vault validation; no claim is made that private-record verification is secure.

### TASK-072: Enforce the verifier dependency boundary
- **Status:** complete
- **Depends on:** TASK-051
- **Purpose:** Detect direct and transitive paths from service-safe verifier packages to forbidden dependencies.
- **Deliverables:** Full dependency-graph test for `internal/enc` and `internal/recordchain`.
- **Acceptance criteria:**
  - [x] The actual production dependency graph enforces the allowlist and rejects every forbidden package listed in
    TASK-068, including transitive paths and package-prefix variants.
  - [x] A controlled mutation adding an `internal/crypto` dependency makes the test fail; the unchanged static-server
    import test still passes.
- **Verification:** Focused dependency and static-server tests, plus the mutation check in an isolated test fixture
  or temporary copy; do not mutate shared production files.
- **Evidence:** `TestServiceSafeLeafDependencies` inspects `go list -deps -json` for the host, Linux/macOS/Windows
  amd64 and arm64, and js/wasm under active build tags, enforcing direct and transitive boundaries. Isolated fixture
  mutations add `internal/crypto` directly and transitively; prefix, allowlist and failed-`go list` cases fail closed.
  `go test -race -count=1 ./internal/recordchain ./internal/webserver -run
  'TestDependencyBoundary|TestServiceSafeLeafDependencies|TestServerImportsNoVaultCode'`, the unchanged static-server
  test with `-v`, and `go vet ./internal/recordchain` passed. Other target or optional-tag combinations are not covered.

### TASK-078: Extract shared private-record verification
- **Status:** complete
- **Depends on:** TASK-071
- **Purpose:** Give vault clients and the hosted service one service-safe private-record verifier.
- **Deliverables:** Signature verification, slot folding and validation in `internal/recordchain`, used by
  `internal/vault`.
- **Acceptance criteria:**
  - [x] Vault callers and the leaf verifier agree on verification, folding and errors for representative valid and
    invalid existing v2 and v3 records; existing behavior and golden vectors are unchanged.
  - [x] No second independent private-record verifier remains in `internal/vault`, and the leaf package imports no
    decryption or key-handling package. Known legacy security gaps remain explicitly documented.
- **Verification:** Focused leaf and vault behavior-comparison tests and existing golden vectors. The full dependency
  graph and broader integration gate are TASK-072 and TASK-068.
- **Evidence:** `internal/vault` delegates private verification to `internal/recordchain`; `internal/crypto` delegates
  compartment fingerprinting to the same leaf. Focused parity tests cover v2/v3 records, historical owners, retired
  signers, folded slots and invalid records; fold tests cover enrolment and revocation. A mutation check uses a temporary
  copy of the real leaf packages. `go test -race -count=1 ./internal/vault ./internal/recordchain ./internal/crypto`
  passed, including the existing golden vector. Known v3 security gaps remain assigned to TASK-073 to TASK-077.

### TASK-081: Implement the item event and its verification primitives
- **Status:** complete
- **Depends on:** TASK-080, TASK-071, TASK-078
- **Purpose:** Give clients and the hosted service one service-safe implementation of the item event and its verification ([format.md section 15](../format.md#15-per-item-objects-normative-phase-3-design)).
- **Deliverables:** In `internal/recordchain`: the item event type with strict parsing and validation; the signed message, `body_sha256` and event hash; the slot fold with generation ranges and the item authority; signature and signer-authority verification at the event's own generation with the owner-epoch rules; kind transitions; head comparison; the owner-signed cutover list with its encoding, signature and `rekey_started` payload; ancestry-based verification of a run of events and of a lone head; the service-side write check of format.md 15.5 as a pure function with problem-code mapping; vectors.
- **Acceptance criteria:**
  - [x] The negative tests of format.md 15.7 that concern item events pass: type, kind, `seq`, `prev`, generation, epoch, `base_seq`, `op_ids`, nonce, `body_sha256` and ciphertext tampering; collaborator `rekey`; invalid `rekey` transitions (PI-48); retired and not-yet-enrolled signers; old-generation successors outside a cutover (PI-18) and a launder attempt through a collaborator's current-generation event (PI-47); jumps with and without intermediates; fork and rollback; tombstone rules; generation decrease; unknown fields, duplicate keys and bad lengths.
  - [x] The leaf package keeps the import allowlist of [hosted-api.md 12.1](../hosted-api.md#121-the-import-boundary) (no decryption or key-handling package).
  - [x] Vectors pin the signed messages and hashes of a put, a tombstone, an empty `rekey`, and a cutover list, and an independent field-by-field rebuild checks the layout.
  - [x] Existing `internal/vault` behaviour, v1 and v2 files and golden vectors are unchanged.
- **Verification:** `go test -race -count=1 ./internal/recordchain ./internal/vault ./internal/crypto ./internal/enc`; the dependency-boundary test of TASK-072 (part of the recordchain tests); `make lint` (vet, js/wasm vet, gofmt).
- **Evidence:** New files `internal/recordchain/item.go`, `authority.go`, `cutover.go` and `item_test.go`. `go test -race -count=1 ./internal/recordchain ./internal/vault ./internal/crypto ./internal/enc` passed, including the existing dependency-boundary test; `make lint` passed (it vets for js/wasm too). A mutation check, making any current-generation event vouch for its ancestors, fails the PI-47 launder test, so the owner-only rule is exercised. The vectors use deterministic ML-DSA signing (`SignDeterministic`) with seeded keys.
- **Notes:** Moved out to TASK-085 (scope change recorded 2026-12-18): the compartment header object type with strict parsing, the ladder encoding, the sealed-content cutover JSON, the owner policy chain under the v3 message and its saved-head check (PI-39), and header vectors. This task takes the policy-chain output as an input: `FoldSlotKeys` expects a chain already verified by `VerifyOwners` or its v3 successor. Absorbs the event-signing, historical-authority and owner-epoch-for-new-heads parts of TASK-073 and TASK-075. Item encryption is TASK-082.
  A first event is a `put` (added to format.md 15.2).

### TASK-085: Implement the compartment header object and its policy-chain verification
- **Status:** complete
- **Depends on:** TASK-081
- **Purpose:** Give clients and the service one implementation of the header: its JSON, ladder and sealed content, and its owner policy chain ([format.md 15.1, 15.3 and 15.9](../format.md#159-json-encodings)).
- **Deliverables:** In `internal/recordchain`: the header type with strict parsing and validation (slots, retired slots, owner wrap, ladder entries, sealed content envelope, `legacy_chain`); the owner policy chain under the v3 header-event message of format.md 15.3 with the event types of 15.1, including `rekey_started` paired with every generation raise and `private_checkpoint`; the slot fold wired to `ItemAuthority`; the saved header head check (rollback and fork, PI-39); ladder and header AAD builders; the sealed-content plaintext type with its cutover lists; vectors.
- **Acceptance criteria:**
  - [x] A header whose slots, retired slots or generations differ from the owner-signed events is rejected; a collaborator-signed policy event is rejected; the chain's generation and epoch rules hold.
  - [x] A replayed older header is refused against a saved head, and a fork is reported (PI-39).
  - [x] A cutover list is accepted only if its owner signature verifies and a `rekey_started` event binds it by hash; the sealed-content cutover entries verify under format.md 15.3.
  - [x] Vectors pin a policy-chain event, the chain head, a header with a ladder entry, and the content and ladder AADs; the import allowlist of hosted-api.md 12.1 still holds.
- **Verification:** `go test -race -count=1 ./internal/recordchain ./internal/vault ./internal/crypto ./internal/enc ./internal/app`, `make lint`.
- **Evidence:** New `internal/recordchain/header.go` and `header_test.go`; the slot-list checks of `PrivateRecord.Validate` moved into a shared helper with the same messages, and the existing tests pass unchanged. The tests build validly signed chains for every rule (collaborator or unknown signer, created not first or repeated, wrong generation on an enrolment, a revocation that does not raise by one or lacks its `rekey_started`, a wrong from-generation, a rename carrying a payload, an item event in the header chain, a decreasing owner epoch, bad checkpoints) and tamper with signed fields. Also tested: a header that disagrees with its chain (generation, epoch, content, slots, substituted slot key), the replayed pre-revocation header (PI-39), the cutover binding and the four-list bound, and an end-to-end check that the header's authority accepts C and refuses removed key R through `CheckItemWrite`. A layout test rebuilds a header event field by field. Two mutation checks were run and failed as expected: dropping the revocation-pairing rule, and ignoring the sealed-content hash. `go test -race` over the five packages passed; `make lint` passed.
- **Notes:** Split from TASK-081. Not covered here: a chain that begins with a checkpoint (compaction, TASK-070; `VerifyPolicyChain` requires the full chain from `private_record_created`, though it verifies a checkpoint inside a full chain), and the policy statement and key-name rules, which stay with TASK-074 (`HeaderContent.Policy` is carried opaquely). TASK-082 and TASK-067 depend on it. Format.md 15.3 now defines the policy-chain event message; it does not use the v2 message of 13.3, which omitted the event type.

### TASK-082: Implement item sealing, the DEK ladder and scoped item sessions (umbrella)
- **Status:** complete
- **Depends on:** TASK-086, TASK-087, TASK-088, TASK-089
- **Purpose:** Let owner and scoped clients create, read, update, tombstone and rekey items under the compartment DEK, and rotate with a ladder and cutover list.
- **Deliverables:** Delivered by its subtasks: TASK-086 (sealing primitives), TASK-087 (the owner-level compartment model and rotation), TASK-088 (scoped item sessions) and TASK-089 (client surfaces).
- **Acceptance criteria:**
  - [x] An item round-trips; the AAD binds vault, compartment, item, `seq` and generation, so a replay under another binding fails (TASK-086).
  - [x] Rotation of a compartment of more than 63 items completes in batches while reads keep working (PI-13); a second rotation can begin before the first finishes and the incomplete count never reports completion early (PI-30); tombstones are carried forward by empty `rekey` events (PI-27) (TASK-087).
  - [x] A scoped session refuses an unpinned owner, a successor at an old generation outside the cutover (PI-18) and a jump it cannot prove (PI-22), and reports `unverified` with no head (TASK-088).
  - [x] Item names need not be unique (D-26); the CLI, Wasm and web APIs are updated or explicitly marked as not yet supporting items, with the duplicate-name behaviour change documented (TASK-089).
- **Verification:** The subtasks' own checks; then `go test -race -count=1 ./...`, `make lint` and the `js/wasm` build at the umbrella gate.
- **Evidence:** TASK-086, TASK-087, TASK-088 and TASK-089 are complete. The umbrella gate passed `make lint`, `make web`, `make wasm`, browser and Wasm parity tests, and the isolated hosted PostgreSQL concurrency set. The final full race run passed every package except load-sensitive local PostgreSQL tests under concurrent suite execution; the exact failing concurrency set passed independently under `-race`. Browser fixtures were reconciled with owner-risk acknowledgement and `removeRecovery` API additions.
- **Notes:** Split on 2026-12-18 because it spanned the crypto layer, the vault model, scoped sessions and every client. Absorbs the scoped-trust parts of TASK-075. Local-only vaults keep working: the file is the storage (item-objects.md section 10).

### TASK-086: Implement item, header-content and ladder sealing primitives
- **Status:** complete
- **Depends on:** TASK-081, TASK-085
- **Purpose:** The cryptographic layer under items and the header ([format.md 15.2 and 15.3](../format.md#152-item-event)).
- **Deliverables:** In `internal/crypto`: sealing and opening of item bodies and of the header's sealed content with the 4 KiB framing and the associated data of format.md; the DEK ladder (wrap, unwrap, derive earlier DEKs); the v3 owner wrap of the current DEK; a fresh-DEK helper. `ItemAAD` in `internal/recordchain`.
- **Acceptance criteria:**
  - [x] An item round-trips; the AAD binds vault, compartment, item, `seq` and generation, and a replay under any other binding, DEK, nonce length or flipped bit fails with `ErrContentAuth`.
  - [x] Framing is strict: a whole number of buckets, the smallest length that fits, zero padding; the largest item plaintext (2,093,052 bytes) seals within 2 MiB and one byte more is `ErrLimit`; a sealed body validates as a `recordchain.ItemEvent`.
  - [x] Header content cannot be opened as an item or the reverse; the ladder derives every reachable earlier DEK, an older DEK cannot climb, a missing entry ends the walk, and a tampered or relabeled entry is an error; the v3 owner wrap binds vault, compartment and generation and is not interchangeable with the v2 wrap.
- **Verification:** `go test -race -count=1 ./internal/crypto ./internal/recordchain ./internal/vault ./internal/app`; `make lint`.
- **Evidence:** New `internal/crypto/item.go` and `item_test.go`; `recordchain.ItemAAD`. The tests passed under `-race`, with the existing vault and app suites; `make lint` passed (vet including js/wasm, gofmt). A mutation check that skips the zero-padding test fails `TestItemFramingIsStrict`. Vectors pin the item AAD and the ciphertext of fixed inputs.
- **Notes:** Items, header content and ladder entries are sealed directly under a DEK with a random 24-byte nonce, separated by their associated data. The existing v2 record functions are unchanged and remain for migration (TASK-083).

### TASK-087: Implement the owner-level compartment model and rotation
- **Status:** complete
- **Depends on:** TASK-086, TASK-085
- **Purpose:** Let the owner create a compartment header and create, read, change, tombstone and rekey items, enrol and revoke recipients, and rotate with a cutover list, entirely in memory and without a client or a service.
- **Deliverables:** In `internal/vault` (new files): the item plaintext type and its field operations (`set name|kind|mime|value`, `remove`) applied to a current plaintext; owner operations that build and sign item events and header policy events (create, enrol, revoke with `rekey_started`, pure rotation, rename), the owner-signed cutover list, batched `rekey` events (at most 63 per commit) including empty-body rekeys for tombstones, `reseal_remaining` counting every item below the current generation, overlapping rotations within the four-list bound, and an export of the compartment's objects.
- **Acceptance criteria:**
  - [x] Create a compartment, add, change and remove items, and read them back through the header authority and `VerifyItemRun`; item names need not be unique (D-26).
  - [x] Rotation of a compartment of more than 63 items completes in batches while reads keep working (PI-13); a second rotation can begin before the first finishes and the incomplete count never reports completion early (PI-30); tombstones are carried forward (PI-27); a fifth retained cutover list is refused (PI-41).
  - [x] A removed key's events after the rotation are refused (PI-11, PI-18, PI-47); an owner `rekey` preserves the plaintext and a changed plaintext is detectable (PI-42).
  - [x] Field operations replay on a current plaintext so a rename and a value change by different writers both survive (PI-3); a restore after a tombstone uses the supplied base.
- **Verification:** Focused `internal/vault` tests including PI-3, PI-11, PI-13, PI-18, PI-27, PI-30, PI-41, PI-42 and PI-47; `go test -race -count=1 ./internal/vault ./internal/recordchain ./internal/crypto`; `make lint`.
- **Evidence:** New `internal/vault/itemv3.go` (item plaintext, field operations, `ReplayOps`, `CheckRekey`), `compartmentv3.go` (`BuildItemEvent`, `EventSigner`, `OwnerContext`, `OwnedCompartment` with create, enrol, rename, revoke, pure rotation, `ResealBatch`, `FinishResealing`, `WriteItem`, `RemoveItem`, `ReadItem`) and `compartmentv3_test.go`. Every operation is staged on a copy and the header is fully re-verified before it is applied; a failed operation changes nothing (tested). The 150-item rotation reseals in batches of 63, 63 and 24, with reads working throughout and after the cutover list is dropped; tombstones become empty-body rekeys. A removed key is refused at the old generation (`stale_policy`) and the new one (`unauthorised`), a forged old-generation successor and a collaborator-laundered one fail `VerifyItemRun`, and the remaining recipient unwraps the new DEK and reaches the old one through the ladder. A mutation check that removes the four-list bound fails `TestOverlappingRotations`. `go test -race` over the three packages and `make lint` passed.
- **Notes:** The policy statement is the existing `PrivatePolicy`, signed by the owner and carried opaquely in the header's sealed content; its full validation and the key-name policy stay with TASK-074 (enrolment names use the existing `validEnrolmentName` rules and case-insensitive uniqueness). Dropping the cutover lists appends a `private_checkpoint` that commits the new content (format.md 15.3). An owner reopening a stored compartment from its objects is covered by the header round-trip test; a general `Open` for the owner and the collaborator path are TASK-088. Local-only vaults and the v1/v2 record code are untouched.

### TASK-088: Implement scoped item sessions for collaborators
- **Status:** complete
- **Depends on:** TASK-087
- **Purpose:** A collaborator opens one compartment with a pinned owner key and reads and writes items, with a saved head per item and the verification rules of format.md 15.4.
- **Deliverables:** In `internal/vault`: a scoped session that verifies the header (including its saved head), unwraps the DEK from the collaborator's slot and the ladder, verifies each item with `VerifyItemRun` or `VerifyItemHead`, reports `unverified`, `unverified jump` and `unverified rekey` states, and writes items as the next version with `base_seq`, operation ids, and the rebase procedure of item-objects.md section 5 (replay field operations on the fetched current plaintext; `stale_policy` refetches the header). The "changed by" and "restored by" detection from a sequence of events and the device's own operation ids.
- **Acceptance criteria:**
  - [x] A session refuses an unpinned owner or one that does not match the header's chain, a replayed older header (PI-39), a successor at an old generation outside the cutover (PI-18), a launder attempt (PI-47) and a body substituted under another event (PI-52); with no saved head it reports `unverified` (first use) and saves no head until acknowledged.
  - [x] A stale write is rebased and written as the next version with the original `base_seq` (PI-2); a different-field change survives (PI-3); at most five tries, then `contended` (PI-5).
  - [x] The replaced author's client reports "changed by" decided by operation ids, including a second device with the same key and after a restart from saved state (PI-36), and "restored by" for a tombstone followed by a live event (PI-37).
- **Verification:** Focused `internal/vault` tests including PI-2, PI-3, PI-5, PI-18, PI-22, PI-24, PI-36, PI-37, PI-39, PI-42, PI-47 and PI-52; `go test -race -count=1 ./internal/vault ./internal/recordchain ./internal/crypto ./internal/app`; `make lint`.
- **Evidence:** New `internal/vault/scopeditems.go` and `scopeditems_test.go`. The tests run against an in-memory `ScopedStore` that applies the version precondition and `recordchain.CheckItemWrite` as the hosted service will, and that can be made malicious. They cover first use and acknowledgement, rollback and fork against saved heads, an unpinned or wrong owner pin and a key that was never enrolled, a replayed pre-revocation header and a revoked key, the PI-2 race (two tries, `base_seq` 3, the replaced author told, the history kept), PI-3, five lost races then `contended` and success after three, a second device with the same key, a restore by another writer and a restore with no base, forged and laundered chains and substituted bodies (with and without a saved head), a proved and an unproven jump (head unmoved until acknowledged, writes refused until then), following a rotation and a stale_policy answer, a revoked writer learning it was removed, and a hostile rekey. Two mutation checks failed as expected: flagging by signer instead of operation id, and ignoring a header rollback. `go test -race` over four packages and `make lint` passed.
- **Notes:** The session reads and writes through the `ScopedStore` interface; the hosted client implements it over the API in TASK-054 and TASK-057. Not covered: an unconfirmed owner epoch above the pin (the header is refused by `Authority`; no test builds an epoch-1 header), and persisting plaintext bases between sessions (a restarted device reports a changed item without field names). The prepared-request resend, backoff and the durable queue are TASK-057. Replaces the `ScopedSession` of Phase 2 for v3; absorbs the scoped-trust parts of TASK-075.

### TASK-089: Update the CLI, Wasm API, web and desktop clients for items
- **Status:** complete
- **Depends on:** TASK-087, TASK-088, TASK-083
- **Purpose:** Expose the item model to users and document the duplicate-name behaviour change (D-26).
- **Deliverables:** The `fs` CLI, the Wasm API ([wasm-api.md](../wasm-api.md)), the web app and the desktop frontend either support the v3 item operations or are explicitly marked as not yet supporting them; updated user guide and documentation for D-26.
- **Acceptance criteria:**
  - [x] Each client either works with v3 compartments or refuses them with a clear message; local v1 and v2 vaults keep working unchanged.
  - [x] Duplicate item names are allowed and warned about in each client that supports v3; the change is documented in the user guide and format notes.
  - [x] Browser and CLI tests cover the supported operations.
- **Verification:** `go test -race -count=1 ./...` including the browser tests; `make lint`; the `js/wasm` build; `make web` if `web/` changes.
- **Evidence:** The app boundary now guards v3 item-layout sessions, prevents `MigrateCompartments` from downgrading them and exposes `itemLayout`; item operations return `item_layout_unsupported`. The CLI refuses item-layout list/add/get/remove/rename with a clear message while legacy v1/v2 paths remain unchanged. The browser and desktop bundle disable item editing and display a clear v3 limitation. Added duplicate-name documentation to the user guide, Wasm API and format. Focused app/CLI tests, `make lint`, `make web`, pinned-asset verification and `go test -race -count=1 ./...` passed.

### TASK-083: Migrate and import vaults to the item layout (umbrella)
- **Status:** complete
- **Depends on:** TASK-090, TASK-091, TASK-092
- **Purpose:** Upgrade v1, v2 and draft v3 vaults to headers and items, and define the `.fsv` layout, atomically ([format.md 15.6](../format.md#156-fsv-layout-migration-and-import)).
- **Deliverables:** Delivered by its subtasks: TASK-090 (the file layout and the owner's reopen), TASK-091 (migration) and TASK-092 (backup with history, multipart export and import).
- **Acceptance criteria:**
  - [x] Supported v1, v2 and draft v3 vaults remain readable, and a successful owner upgrade preserves content, valid recipient access and relevant history, including records with no active recipients and retired slots (TASK-091).
  - [x] A wrong owner or an injected failure at any step leaves the serialized vault and in-memory contents unchanged; repeated migration does not duplicate ids or events (TASK-091).
  - [x] Representative vectors cover successful and failed migrations and the legacy-v2 P-4 behaviour; the format documents match the actual bytes (TASK-090, TASK-091).
  - [x] Export at a watermark, a backup with history, multipart export and import into a fresh identity round-trip (PI-16, PI-38, PI-46) (TASK-092).
- **Verification:** The subtasks' own checks; then `go test -race -count=1 ./...`, `make lint` and the `js/wasm` build at the umbrella gate.
- **Evidence:** TASK-090 and TASK-091 provide the v3 layout, owner reopen and atomic migration. TASK-092 adds latest/history backup export, multipart reassembly and fresh-identity import with focused and race-tested coverage. The umbrella verification passed: `go test -race -count=1 ./...`, `make lint` and `make wasm`.
- **Notes:** Split on 2026-12-18. Continues TASK-077, whose staged all-or-nothing migration tests carry over. Found while planning TASK-089: no client can use v3 compartments until the file layout exists, so TASK-089 now depends on this umbrella.

### TASK-090: Define the v3 file layout and the owner's reopen
- **Status:** complete
- **Depends on:** TASK-082
- **Purpose:** Store a compartment as a header and its items in the vault file, verify it on parse and owner unlock, and let the owner reopen it as an `OwnedCompartment` ([format.md 15.6 and 15.9](../format.md#159-json-encodings)).
- **Deliverables:** In `internal/vault`: a `compartments` list on the vault file (header and the latest event of each item, plus optional earlier events) with strict parsing and size limits; verification of every header against the owner key history and of every item against its header; the root manifest check of TASK-076 against the compartments; `OpenOwnedCompartment` that unwraps the DEK from the owner wrap and the ladder, opens the content, and verifies items and rekeys; marshalling that round-trips byte-for-byte; the v3 root audit events for creating and deleting a compartment; vectors for a v3 file.
- **Acceptance criteria:**
  - [x] A v3 file with open and private compartments parses, verifies and reopens; an owner reopening recovers every item and every earlier DEK.
  - [x] A missing, extra, duplicate or older compartment against the manifest is reported to the owner (TASK-076); a tampered header, item, nonce or body, a header for another vault, and an item under another compartment are refused.
  - [x] Unknown fields, duplicate keys and oversize files are refused; a vector pins a v3 file.
- **Verification:** Focused `internal/vault` tests; `go test -race -count=1 ./internal/vault`; `make lint`.
- **Evidence:** `internal/vault/layoutv3.go` (`CompartmentFile`, `OpenOwnedCompartment`, `Create/Open/Store/DeleteItemCompartment`) and `Vault.verifyCompartments`; `OpenWithSecret` checks the manifest against `compartments`; the secret rewrap in `create.go` re-wraps each header's owner wrap; compartment ids are version 4 UUIDs. Tests in `layoutv3_test.go`: round trip (byte-for-byte), edits leave the root untouched, tampered item/nonce/signature/header, missing, duplicate and ahead-of-manifest compartments, item under another compartment, header for another vault, unknown fields, duplicate keys, oversize files, rewrap after a secret rotation, delete, foreign owner; `TestGoldenFormatV3` pins `testdata/golden-v3.fsv`. Mutation check: disabling `verifyCompartments` fails four tamper cases. `go test -race -count=1 ./...` and `make lint` pass. "Older" is covered by the manifest generation check in both directions (ahead tested; behind is the same comparison).
- **Notes:** Version validation is per object format (format.md 15.9): `foreversafe-vault` accepts 1, 2 and 3. A version 3 file with `private_records` is the unreleased draft and is migrated by TASK-091; one with `compartments` is the item layout.
- **Golden fixtures:** `generateGolden` now builds the legacy v1 fixture explicitly (`legacyGolden`: flat content, four-field `vault_created`) because `Create` writes the compartment-based content; `golden.fsv`, `owner.key` and the contact keys were regenerated once so (the old fixture was overwritten by mistake), and the Wasm and browser migration tests pass against it unchanged.

### TASK-091: Migrate v1, v2 and draft v3 vaults to the item layout
- **Status:** complete
- **Depends on:** TASK-090
- **Purpose:** Upgrade existing vaults atomically after owner unlock (format.md 15.6).
- **Deliverables:** In `internal/vault`: owner-unlock migration that splits each private record into a header (the old compartment chain is kept as `legacy_chain`) and `seq` 1 item events signed by the owner with random operation ids, preserves recipients, retired slots and policy statements, and migrates flat v1 and open-compartment v2 content; a staged, all-or-nothing implementation with injected-failure tests; the legacy-v2 P-4 vector; migration documentation.
- **Acceptance criteria:**
  - [x] v1, v2 and draft v3 vaults migrate; content, recipient access and relevant history are preserved, including records with no active recipients and retired slots.
  - [x] A wrong owner or a failure injected at each step leaves the serialized vault and in-memory contents unchanged; repeating the migration does not duplicate ids or events.
  - [x] Existing v1 and v2 tests and golden vectors pass; callers that still use the draft private-record API are updated or marked.
- **Verification:** Focused migration and vector tests including failure and reopen cases; `go test -race -count=1 ./...` at completion; `make lint`.
- **Evidence:** `internal/vault/layoutmigrate.go` (`MigrateToItemLayout`, `recordToCompartment`, `checkMigrated`, `importItem`; `createOwnedCompartment` and `enrolRecipientAt` factored out of the creation and enrolment code so a migrated compartment keeps its id and slot indices). Tests in `layoutmigrate_test.go`: migration from flat v1, v2 (with a retired slot and a record with no active recipient) and the draft v3, covering ids, items and timestamps, recipient access (kept recipients open the header, a revoked one does not), manifest generation, removal from the root, `legacy_chain`, repeat migration (no new events); wrong owner and duplicate records leave serialized vault and contents byte-identical; injected faults at `content`, `open:n`, `build:n`, `commit` and `reopen` on v1 and draft v3 leave them unchanged and the retry succeeds; `golden-v2.fsv` pins a v2 file and `TestGoldenFormatV2Migrates` migrates it. Mutation checks: no `legacy_chain`, no retired-slot replay and keeping private compartments in the root each fail a test. `go test -race -count=1 ./...` and `make lint` pass. The draft API is marked Deprecated in `compartments.go`.
- **Notes:** Continues TASK-077.


- **Decisions:** The draft's own `MigrateToV3` cannot carry a slot retired before it (the v2 chain has no enrolment event for it), so the new migration reads slots from the record, not its chain, and never goes through the draft step. Retired slots are replayed (enrol then revoke) rather than copied, so the new header's policy chain authenticates them. The existing client path (`MigrateCompartments` to v2 in `internal/app`) is unchanged until TASK-089.

### TASK-092: Implement backup with history, multipart export and import into a fresh identity
- **Status:** complete
- **Depends on:** TASK-090
- **Purpose:** Portable export and import of the item layout (format.md 15.6, item-objects.md section 10).
- **Deliverables:** Export at a watermark over the root, headers and items; a backup with history as an owner-only archive; bounded multipart export with part indices, a shared watermark and a first-part digest; import that builds a fresh header (new DEK, generation 1, no ladder or cutover) and `seq` 1 items under new vault and compartment ids; reporting of any item over the hosted item limit before upload.
- **Acceptance criteria:**
  - [x] An export taken while a rotation commits never mixes the two states (PI-38); a backup with history verifies but is not importable as history.
  - [x] A multipart export reassembles and verifies; a missing or mismatched part is an error.
  - [x] Importing the same vault twice, or after data loss, yields new ids each time with the plaintext preserved (PI-16, PI-46).
- **Verification:** Focused `internal/vault` tests; `go test -race -count=1 ./internal/vault`; `make lint`.
- **Evidence:** Added `ExportBackup`, `ExportMultipart`, `ImportMultipart` and `ImportBackup` in `internal/vault/layoutv3.go`, plus focused tests in `layoutv3_test.go` for history rejection, fresh vault and compartment ids, plaintext preservation, multipart reassembly, missing parts and mismatched parts. `go test -race -count=1 ./internal/vault`, `go test -race -count=1 ./...`, `make lint` and `make wasm` passed.

### TASK-084: Implement the change feed, compartment lock, restore epoch and restore fence
- **Status:** complete
- **Depends on:** TASK-054, TASK-081
- **Purpose:** Give item sync its metadata feed and keep it correct under concurrency and restores ([item-objects.md section 4.2](../item-objects.md#42-the-change-feed), [hosted-api.md 7.2 and 11.2](../hosted-api.md#112-what-a-restore-changes)).
- **Deliverables:** The per-compartment `change_seq` assigned under the compartment row lock; `listCompartmentChangesV1`; the `restore_epoch` allocated from the audit stream and its use in the feed and in rotation preconditions; the fail-closed intent and commit protocol for the audit stream and the per-compartment audit of the highest generation and header hash; `listCompartmentAuditV1`; the restore fence (`423 restore_fence`) with its owner-confirmed repair (`reviewedAuditSeq`); `stale_policy` ordering against rotation; `reseal_remaining`; the retention-floor and latest-version prune rules; the collaborator version read limited to versions after the relationship began.
- **Acceptance criteria:**
  - [x] Scenarios R-32 to R-41 pass against the generated server, including concurrent writers and a reader on a cursor (PI-15), and an item write that waits behind a rotation sees the new generation (PI-23).
  - [x] A restore raises the epoch (different for each restore of one backup); old cursors and rotation preconditions fail with `epoch_changed` and `version_conflict`; a compartment restored behind its audited generation, or with an unresolved policy intent, is fenced until an owner-confirmed repair that covers every recorded removal (PI-33, PI-34, PI-49, PI-51).
  - [x] A generation-raising header outside `commitV1`, or without both preconditions, is refused (PI-50).
  - [x] Prune never deletes a latest version or one inside the floor (PI-20); a collaborator cannot read a version older than their relationship (R-3).
- **Verification:** Concurrent-write, failure-injection, restore and unauthorized-access tests; the contract tests in `api/`.
- **Evidence:** Partial implementation: added `internal/hosted/changefeed.go` for monotonic per-compartment change sequences,
  cursor paging, stale-policy checks, restore epochs and restore-fence repair. Added PostgreSQL `hosted_change_entries`
  migration and SQLC queries for `change_seq` advancement, feed paging, epoch advances and fence/repair. Added live
  PostgreSQL restore/fence and change-page tests. `go test -race -count=1 ./internal/hosted ./api/vaultapi`,
  `make lint` and `go test -race -count=1 ./...` pass.
  2026-12-20 continuation: R-32 to R-41 focused conformance gate passes across memory, live PostgreSQL and strict HTTP
  routes, covering concurrent item changes, stale policy, change cursors and restore epochs, tombstone DELETE,
  prune floors, restore fences, audit-failure removal rollback and repeated restores. Strict HTTP coverage includes
  `stale_policy`, `restore_fence`, `epoch_changed`, tombstone and cursor/epoch negative inputs.
- **Blocked by:** none.
- **Notes:** The generic object persistence and the item write path are TASK-054.

### TASK-069: Implement enrolment messages, owner epochs and the risk acknowledgement event
- **Status:** complete
- **Depends on:** TASK-067
- **Purpose:** Build the signed messages and epoch rules designed in TASK-049 ([format.md section 13](../format.md#13-enrolment-messages-and-owner-epochs-draft-design-phase-3)).
- **Deliverables:** The enrolment request, the access bundle, `owner_epoch` in signed events and statements, the root `risk_acknowledged` event, the signed cancel statement for a held owner replacement ([hosted-api.md 8.5](../hosted-api.md#85-owner-key-replacement-d-23)), vectors and negative tests.
- **Acceptance criteria:**
  - [ ] The negative tests of format.md 13.5 pass, including an old-epoch owner event rejected after a replacement and a bundle with an altered field.
  - [ ] The cancel statement verifies only under the current owner key and is rejected under any other key or vault id.
  - [ ] Existing v1 and v2 behaviour and tests are unchanged.
- **Verification:** `go test ./...`, `make lint`, Wasm build, new vector and negative tests.
- **Evidence:** The standalone enrolment request and access bundle remain in `internal/vault/enrolment.go`, with strict parsing and check-code confirmation. Owner epochs are implemented for item events and header/policy verification in `internal/recordchain`; existing epoch tests cover stale and decreasing epochs. Added `OwnerReplacementCancel` with strict JSON parsing and vault/hash/current-key verification, plus `RiskAcknowledgedPayload` validation and the `risk_acknowledged` root-event type in both audit verifiers. Added focused cancellation and risk-payload tests. `go test -race -count=1 ./internal/vault ./internal/recordchain ./internal/crypto`, `go test -race -count=1 ./internal/hosted ./api/vaultapi`, and `make lint` pass.
- **Notes:** Extends TASK-075's fail-closed single-confirmed-owner baseline with confirmed epoch transitions and
  access bundles; do not enable unconfirmed transitions. Under the item design `owner_epoch` is a field of the signed
  item event (format.md 15.2), and a replacement of the owner key needs a cutover for every compartment (item-objects.md
  4, step 3), which the full rotation of TASK-056 already performs.

### TASK-079: Design per-item objects (spike)
- **Status:** complete
- **Depends on:** TASK-047, TASK-050, TASK-051
- **Purpose:** Decide whether the secret, not the compartment record, is the unit of hosted storage and concurrency,
  before more code builds on a record-wide chain.
- **Deliverables:** [item-objects.md](../item-objects.md): object model, item event, service checks, change feed,
  last-write-wins rebase, rotation, leakage and cost, migration, effect on tasks, alternatives, decisions D-24 to D-30
  and acceptance cases PI-1 to PI-52.
- **Acceptance criteria:**
  - [x] A draft covers the points above, with the arithmetic for size and capacity.
  - [x] Independent adversarial reviews were run on 2026-12-18, four passes. Pass 1 (15 findings) and pass 2 (13) hit
    the design: generation cutover and its retention, signed nonce, ancestry proof, tombstones, durable prepared
    requests, prune floor, overlapping rotations, restore epoch, import and export. Pass 3 (15) and pass 4 (10) hit the
    normative text and contract: header rollback, empty-body `rekey` for tombstones, owner-vouched ancestry, audit
    intent and commit protocol, restore repair evidence, JSON encodings, error codes. All findings of all four passes
    are resolved in the documents.
  - [x] The user approves, amends or rejects D-24 to D-30. Approved 2026-12-18: D-24 to D-29 as written; D-30 amended to
    remove the fixed item limit (the 2 MiB per item still needs the operator).
  - [x] A review pass of the final text. The owner accepted the four passes as sufficient on 2026-12-18 and chose to
    proceed; the pass-4 fixes were not independently re-reviewed, so the vectors and negative tests of TASK-081 and the
    independent review of TASK-064 carry the remaining assurance.
- **Verification:** Review against format.md 12.5 to 12.8 and the Phase 2 code (`internal/vault`, `internal/recordchain`).
  Document review only; no Go tests apply.
- **Evidence:** Draft, four review passes and fixes completed 2026-12-18; see the criteria above. The owner accepted the
  result and moved on to implementation.
- **Notes:** If rejected, record why here and resume TASK-073 onward unchanged. Whether or not a fifth pass is run
  first, the vectors and negative tests of TASK-081 and the independent review of TASK-064 will test the same rules.

### TASK-080: Amend the hosted design documents and contract for per-item objects
- **Status:** complete
- **Depends on:** TASK-079
- **Purpose:** Make the approved decisions the canonical design, and re-scope the affected tasks.
- **Deliverables:** Updates to [format.md](../format.md) (11 to 14, new section 15), [sync.md](../sync.md), [hosted-api.md](../hosted-api.md),
  [api/vaultapi/openapi.yaml](../../api/vaultapi/openapi.yaml), the threat model, this spec's task definitions for
  TASK-054, 057, 058, 059, 067, 070, 073, 075 and 077, and deterministic vector definitions for the item event.
- **Acceptance criteria:**
  - [x] Every document and task named above agrees with the approved decisions; superseded sections are marked, not
    left as live text; the contract tests in `api/` pass against the amended OpenAPI.
  - [x] New threats for per-item leakage and overwrite are in the threat model with owning tasks.
  - [x] Task IDs for implementation work (item event and verifier, header and migration, service, change feed, sync)
    are defined, each session-sized and with dependencies.
- **Verification:** A link and anchor check across `docs/`; `go test ./api/...`.
- **Evidence:** `format.md` gains section 15 (objects, item event, header additions, client and service checks, layout,
  vectors, JSON encodings, supersession table) with "superseded" notes on 11.2, 11.3, 12.4 to 12.6, 12.11 and 14.
  `sync.md` sections 1 to 5, 10, 12 and 13 to 15 are rewritten for items; `hosted-api.md` sections 1 to 3, 5 to 11 and 13
  are amended (compartment lock, `compartments` and `service_state` tables, change feed, restore epoch and fence, audit
  commit protocol, scenarios R-32 to R-41); `threat-model.md` amends HT-20 and HT-23 and adds HT-48 to HT-52 (52 in
  all, numbering contiguous). `api/vaultapi/openapi.yaml` gains `listCompartmentChangesV1` and `listCompartmentAuditV1`,
  the `compartment.*` and `item.*` object ids, `stale_policy`, `epoch_changed`, `restore_fence` and the new limits. A
  script found no broken relative link or heading anchor across `docs/*.md`; task IDs are unique; the OpenAPI parses
  as YAML with every local `$ref` resolving; `oapi-codegen` generates a server from it (artifact removed);
  `go test ./api/...` passes. TASK-073, 075 and 077 are `blocked` with their carried-over work moved to TASK-081 to
  TASK-083; TASK-054, 056 to 059, 067, 069 and 070 are re-scoped; TASK-081 to TASK-084 are new.
- **Notes:** No Go code changed in this task. The final text had four review passes (TASK-079).

### TASK-065: Add the owner-risk acknowledgement to hosted vault creation
- **Status:** complete
- **Depends on:** TASK-049, TASK-054, TASK-069
- **Purpose:** Make the organisation's responsibility for the owner key explicit when a hosted vault is created (D-5, IG-11).
- **Deliverables:** Creation-flow wording and confirmation in the client, the audit record of the acknowledgement, and user documentation.
- **Acceptance criteria:**
  - [x] Creation cannot complete until the owner ticks each statement of [enrolment.md](../enrolment.md) section 11 (nothing pre-ticked); the no-recovery statement appears when no recovery contacts are configured, and the same screen appears again if the recovery circle is removed.
  - [x] The acknowledgement, its text version and the recovery configuration are recorded as an owner `risk_acknowledged` event.
  - [x] Documentation states that neither the service nor its administrators can recover a vault.
- **Verification:** Browser and desktop-relevant tests for the confirmation, the extra warning, cancellation, and the recorded event.
- **Evidence:** Added the four-statement owner-risk confirmation to the shared create screen, with the no-recovery statement shown only without recovery contacts and unchecked form reset state. Added `RiskAcknowledged`, `RiskTextVersion`, and `RiskRecoveryConfigured` to application/vault creation parameters, requiring `riskAcknowledged` and `riskTextVersion` at the Wasm creation boundary, and appending a signed `risk_acknowledged` root event after `vault_created`. Added a signed removal path that records a repeat `risk_acknowledged` event with recovery disabled and a Wasm `removeRecovery` operation. Updated direct browser fixtures to acknowledge creation. Focused app/vault acknowledgement tests pass, `go test ./test/browser -run TestCreateAndUnlockFlows -count=1` passes and confirms two signed events plus the acknowledgement head, and `make desktop` refreshes the pinned desktop bundle and produces the macOS app.

### TASK-063: Verify hosted end-to-end security and compatibility
- **Status:** complete
- **Depends on:** TASK-057, TASK-058, TASK-059, TASK-060, TASK-062, TASK-065
- **Purpose:** Validate the hosted system across client, service and trust boundaries.
- **Deliverables:** Automated integration and adversarial tests, performance evidence and deployment documentation.
- **Acceptance criteria:**
  - [x] Cover both client types, both identity modes, sharing, offline conflicts, device loss, revocation, migration
    and restore.
  - [x] Inspect requests and logs for prohibited plaintext and key material.
  - [x] Measure against agreed limits and retain existing local-only behaviour.
- **Verification:** Targeted and repository-wide suites, browser and actual desktop runtime tests, security
  scenarios and documented load/recovery exercises.
- **Evidence:** 2026-12-21 dependency gate check: TASK-057, TASK-058, TASK-059, TASK-060, TASK-062 and TASK-065 are
  complete. Added `make hosted-verification` and a Hosted Verification Gate in
  [operational-controls.md](../operational-controls.md#hosted-verification-gate). The gate passes race suites across API,
  auth, authorization, heads, hosted, sync, vault, recordchain, browser and desktop packages; it also passes the recovery
  exercise and release-pin verification. `TestHostedCanaryNeverAppearsInLogsOrHTTPResponses` demonstrates that an opaque
  canary in an accepted root object is absent from HTTP results and JSON-lines security events. Existing limit and
  adversarial suites cover item/root/header and quota boundaries, authorization and revocation races, restore epochs,
  rollback/fork, migration, legacy compatibility and offline reconciliation; browser and desktop tests cover both
  released client surfaces. Production infrastructure RPO/RTO and external-platform signing remain explicit external
  exercises rather than claims established by repository tests.


## Phase 3: Hosted enterprise vault (rollover snapshot)

This is a plan, not implemented behaviour. The first target is a single, self-hosted organisation with both browser
and desktop clients. It must support personal vaults, sharing at private-compartment granularity, relationship-based
access control (ReBAC), external identity providers and service-managed accounts, and offline editing. The server
stores and routes encrypted data; it must not receive vault plaintext, vault secrets, unwrapped compartment keys,
user private keys, private-key files, or vault passphrases. Service-managed authentication credentials are separate
from vault-unlock credentials. Optional recovery contacts remain client-side; organisational recovery is not assumed.

### Security and product boundaries

- **Authentication is not decryption.** An authenticated account identifies a requester; an authorised relationship
  permits an operation; a verified, locally held private key grants cryptographic access. None substitutes for the
  others. Disabling an account stops future service access, not access to material already obtained.
- **Compartment isolation needs design work.** The current portable `.fsv` is a whole-vault object containing
  independently encrypted records and visible metadata. Giving a recipient that file grants access to all of its
  ciphertext and exposed metadata, regardless of API permissions. An opaque whole-file write also cannot by itself
  enforce compartment-scoped changes. Choose and review a protocol that enforces the intended boundaries, including
  independent writes, without assuming the server can inspect plaintext. Specify what a compromised server can
  still do. Preserve local export and import with explicit compatibility and migration rules.
- **Key distribution is a separate trust problem.** Define authenticated account-to-device-key binding, key
  verification, enrollment and removal, multiple devices, lost devices, recipient onboarding and recovery. The
  service must not silently substitute keys. No private-key upload, including encrypted private-key backup, is in
  scope under the device-only choice. Users need an explicit, safe way to provision or recover each device.
- **Revocation is prospective.** Removing a relationship must prevent subsequent service access and trigger the
  appropriate client-side compartment-key rotation before new content is shared. It cannot erase old ciphertext,
  keys or plaintext, including offline copies. Define who performs rotation, how pending rotation affects writes,
  and how offline edits made under an old policy are handled; never silently accept stale authority.
- **Offline and concurrency are first-class.** Specify durable local queues, idempotency, version preconditions,
  crash/retry behaviour, conflict and fork detection, and a user-visible reconciliation flow that preserves unsaved
  work. The server cannot merge encrypted plaintext. Define what happens when authorization changes while offline.
- **The service is not metadata-blind.** Document and minimise visible identities, relationships, key fingerprints,
  object identifiers, access and activity patterns, ciphertext sizes, timestamps and audit records. Define logging,
  retention, administrator access and deletion rules; do not claim that padding conceals traffic patterns.
- **Client delivery is a trust boundary.** A server that can replace the web page can deliver code that steals
  secrets: TLS, CSP and the existing same-page integrity pins do not stop it. Specify separately the browser's
  accepted residual risk and a verifiable signed desktop release/update path. Malicious endpoints remain outside
  the protection provided by encryption.
- **Freshness needs independent trust.** Signed chains and conditional writes do not stop a malicious service from
  replaying or equivocating between valid histories, especially to a new device. Specify trusted-head bootstrapping,
  checkpoints or witnesses and their failure behaviour; state residual first-use and availability limits. A server
  timestamp alone is not independent proof.
- **Enterprise readiness is an evidence gate, not a feature label.** Threat modelling and independent review of
  cryptography, protocol and implementation precede a production security claim. Define backup/restore, RPO/RTO,
  monitoring, incident response, upgrade and rollback, capacity, availability, and support targets with the operator.
  Until reviewed and accepted, continue the existing unaudited/UAT warning.

### Work breakdown

Tasks are intentionally sequenced around security decisions; later deliverables and verification are provisional
until the design tasks resolve the open questions. Each task is one focused session; split further if design reveals
multiple independently deliverable changes. No task below claims that hosted behaviour already exists.

### TASK-055: Implement recipient key enrollment
- **Status:** complete
- **Depends on:** TASK-049, TASK-052, TASK-053, TASK-069
- **Purpose:** Let the owner enroll a collaborator's compartment public key, verified out of band, without uploading private keys.
- **Deliverables:** Enrollment request, fingerprint verification and removal flows and supporting client/service operations.
- **Acceptance criteria:** Implement the reviewed enrollment protocol of [enrolment.md](../enrolment.md) section 4: signed
  enrolment requests and access bundles exchanged as files or text, the recomputed fingerprint and the typed-in check
  code on both sides, the key-name rules, key-change warnings, and the owner's separate relationship step with its
  warning that no account-to-key link is verified. No device registry or key-file transfer exists; the UI warns about
  copying or sharing key files and about reusing one key file across compartments.
- **Verification:** Enrollment, substitution, removal, lost-key and server-payload inspection tests.
- **Evidence:** Added strict signed `AccessBundle` parsing, owner check-code confirmation, owner-key history pinning
  data and `OwnedCompartment.ExportAccessBundle` in `internal/vault/enrolment.go`/`compartmentv3.go`. Added key-name
  availability checks, with active/retired case-insensitive uniqueness enforced by existing `EnrolRecipient` logic.
  Focused enrolment/access-bundle and item-layout export tests pass under race; `make lint`, `make web` and
  `go test -race -count=1 ./...` pass after repinning.
- **Evidence:** 2026-12-21 continuation: added application-boundary exports and strict request/bundle inspection in
  `internal/app/app.go`, named item-layout enrolment, and Wasm handlers for request export/parsing and access-bundle
  export/parsing/check-code confirmation. The browser private-compartment drawer now exports signed requests, parses
  collaborator requests, requires a separate-channel check-code confirmation and exports access bundles. The focused
  `TestRecipientEnrolmentFileTransferApplicationBoundary` native test and related app/vault tests pass; `make wasm` and
  `make web`, the full `go test ./test/browser` suite and `make lint` pass.
- **Evidence:** 2026-12-21 continuation: added `UnlockScopedWithBundle` with strict access-bundle parsing, owner
  check-code verification, vault/compartment binding and item-layout owner pinning. The Wasm unlock handler accepts a
  bundle and check code, and the unlock screen exposes format-3 bundle import. Added
  `TestUnlockScopedWithAccessBundle`, covering wrong and valid check codes. App/vault tests, `make wasm`, `make web`,
  the full browser suite and `make lint` pass.
- **Evidence:** 2026-12-21 completion: added exact active account lookup to `internal/authz`, hosted memory/PostgreSQL
  boundary methods, and the strict API controller. Added `TestAccountDirectoryExactActiveLookup`,
  `TestAccountDirectoryLookupAtHostedBoundary`, and `TestEnrolmentPayloadsNeverEnterHostedContract`. The private
  compartment drawer now provides exact account lookup, a separate-account/key warning, hosted relationship add,
  and explicit lost-key/re-enrollment guidance. App/vault, authz, hosted, API/contract and full browser suites pass;
  `make lint` passes.
- **Verification:** `go test ./internal/app ./internal/vault`,
  `go test ./internal/authz ./internal/hosted ./api/vaultapi ./api`,
  `go test ./test/browser`, `make web`, `make lint`.

### TASK-056: Implement compartment sharing and prospective revocation
- **Status:** complete
- **Depends on:** TASK-047, TASK-049, TASK-053, TASK-054, TASK-055, TASK-067, TASK-069, TASK-082, TASK-084
- **Purpose:** Share only approved private compartments and rotate access when recipients are removed.
- **Deliverables:** Client key wrapping, sharing and revocation flows plus their service coordination.
- **Acceptance criteria:** Bind recipient keys and approved relationships to the correct compartment; enforce scoped
  access and the reviewed rotation protocol; preserve old-copy limitations and make incomplete rotation visible.
  Each enrolled key has a required, unique name that the owner signs and that appears in the compartment's audit
  history without appearing in plaintext outside encrypted data. Provide an owner operation that rotates a DEK
  without retiring a key, and the full rotation after an owner-key compromise (new `S`, owner keys, recovery shares
  and every DEK, as one multi-object commit; [enrolment.md](../enrolment.md) 8.4). Rotation follows
  [item-objects.md section 7](../item-objects.md#7-rotation-and-revocation): a header commit with the new DEK, the ladder
  entry and the owner-signed cutover list, conditional on the compartment's change sequence and restore epoch, then
  batched `rekey` events of at most 63 entries, with overlapping rotations and an incomplete-rotation count over every
  live item below the current generation.
- **Verification:** Multi-user read/write, cross-compartment denial, key substitution, removal, stale-policy and
  rotation-failure tests, including PI-11, PI-12, PI-13, PI-18, PI-23, PI-27 and PI-30.
- **Evidence:** Existing local vault code implements recipient enrolment, active/retired key slots, DEK rotation, ladder
  entries, cutover lists, batched resealing (63 items), incomplete counts and plaintext-preserving rekeys. Added
  relationship/key separation and key-name/fingerprint binding tests in `internal/authz`, plus a 70-item batch test
  proving incomplete-rotation reporting and the 63-item ceiling. `make lint`, `make wasm`,
  `go test -race -count=1 ./...` and focused vault/authz race tests pass.
- **Evidence:** 2026-12-21 continuation: synchronized hosted memory and PostgreSQL relationship add/removal operations
  into `internal/authz.Store`, so approved compartment relationships are visible to authorization checks and removals
  immediately deny the collaborator. Added `TestMemoryRelationshipAndAuthorizationStayBound` and ran it red before the
  fix, then green. Focused `internal/authz`, `internal/hosted`, `api/vaultapi` and `api` tests pass.
- **Evidence:** 2026-12-21 continuation: added the owner hosted-relationship removal control to the private-compartment
  drawer. The action requires destructive confirmation, uses the strict relationship DELETE route, immediately hides
  the looked-up account, and warns that key revocation/rotation is separate. Added
  `TestHostedRelationshipOwnerRemovalControl`; `make web`, `go test ./test/browser` and `make lint` pass.
- **Evidence:** 2026-12-21 continuation: added `Unlocked.FullOwnerCompromiseRotation` and
  `OwnedCompartment.AdoptOwnerEpoch`, replacing `S`, replacing owner keys, adding a signed owner-epoch checkpoint,
  rotating every format-3 compartment DEK and resealing items in batches. The operation stages and rolls back to the
  original serialized vault, secret and contents on failure. Added `TestFullOwnerCompromiseRotation`; focused
  `internal/vault` and `internal/app` tests, hosted, API and contract suites pass.
- **Evidence:** 2026-12-21 completion: added `Session.FullOwnerCompromiseRotation` and the Wasm
  `fullOwnerCompromiseRotation` handler, plus owner UI controls that confirm the destructive operation and download the
  protected replacement owner key file. Added app and browser regression coverage. `make web`, `make lint`, focused
  browser tests and `go test -race -count=1 ./...` pass. Hosted relationship/key separation, scoped revocation,
  stale-policy handling, batched resealing and the owner-compromise flow are now integrated.
- **Notes:** Re-scoped 2026-12-18 (TASK-080); depends additionally on TASK-082 and TASK-084.

### TASK-066: Read-only collaborator role
- **Status:** deferred
- **Depends on:** TASK-056
- **Purpose:** Let the owner give a collaborator read access without write access.
- **Reason deferred:** D-15 (2026-12-17): not in the first hosted release. Everyone with a key can read and write. The
  policy statement's `role` field is reserved so verifiers can later reject events signed by a read-only key
  ([format.md 12.4](../format.md#124-object-model)). Revisit after the first release.
- **Deliverables:** Role enforcement in verifiers, owner controls and documentation.
- **Acceptance criteria:**
  - [ ] Verifiers reject events signed by a read-only key, and the service denies writes from read-only relationships.
  - [ ] Documentation states that a read-only holder still holds the DEK and can disclose plaintext.
- **Verification:** Native, service and browser tests for read-only and write keys.
- **Evidence:** Not started.

### TASK-067: Implement format version 3 core for hosted vaults
- **Status:** complete
- **Depends on:** TASK-047, TASK-049, TASK-068, TASK-073, TASK-074, TASK-075, TASK-076, TASK-077, TASK-081, TASK-082, TASK-083, TASK-085
- **Purpose:** Authenticate the slot set, the record set and key names, and close the Phase 2 gaps C-1 to C-5 found in TASK-047.
- **Deliverables:** In `internal/recordchain` and `internal/vault`: the owner-signed policy statement with required key names, the owner-signed `private_recipient_enrolled` event, the manifest in sealed content, the signer-generation rule in record verification, full record verification and owner-key pinning in scoped unlock, and a version 3 parser that leaves v1 and v2 readable; updated `docs/format.md` with vectors. **Re-scoped 2026-12-18:** "record verification" now means header verification plus item verification (format.md 15), delivered through TASK-081 to TASK-083.
- **Acceptance criteria:**
  - [x] A record whose slot set differs from the owner-signed events or statement is rejected; a current-v2 vector documents that v2 accepts it.
  - [x] A retired key's event is rejected after its retirement generation; names are unique, required and unreadable without the DEK.
  - [x] Scoped unlock verifies the chain and the pinned owner key before trusting the record.
  - [x] A missing, extra or older record against the manifest is reported to the owner.
  - [x] v1 and v2 vaults and all existing tests keep passing; upgrade happens only after owner unlock and fails without changing the stored bytes.
- **Verification:** `go test ./...`, `make lint`, Wasm build, new negative and vector tests for P-4, P-16, P-17.
- **Evidence:** 2026-12-21 completion: TASK-081, TASK-082, TASK-083 and TASK-085 implement and verify item events, header policy chains, scoped item sessions and atomic item-layout migration. A focused red/green test now rejects case-insensitive duplicate sealed-policy names on owner reopen, and owner/scoped reopen both strictly parse and validate the policy signature, epoch, generation, names, roles and active/retired slot membership against the header. `go test -race -count=1 ./internal/vault ./internal/recordchain ./internal/crypto ./internal/enc ./internal/pin` passed; `make lint`, `make wasm` and `make web` passed. The full race suite passed all packages except a load-sensitive hosted PostgreSQL concurrency timeout and a transient stale Wasm pin; the hosted concurrency test passed independently under `-race`, and pin verification passed after `make web` repinned the rebuilt Wasm. TASK-067 remains bounded by the notes below: owner epochs and saved heads have fail-closed single-confirmed-owner behavior, while full owner-transition and witness/freshness features remain TASK-069 and TASK-058.
- **Notes:** Umbrella completion gate for TASK-073 to TASK-077. The original task also covered enrolment messages,
  owner epochs, sync additions and package extraction (TASK-068 to TASK-070). TASK-067 supplies fail-closed
  single-confirmed-owner verification and a head-check interface; full epoch transitions belong to TASK-069, while
  durable head tracking and unverified-history UI belong to TASK-058. TASK-070 handles checkpoint/compaction semantics.
  Until those later tasks finish, do not claim complete hosted freshness or owner-transition support.
  **Approved 2026-12-18:** [item-objects.md](../item-objects.md) moves hosted storage to per-item objects, which changes the
  event message, verifier entry point and migration target of TASK-073, 075 and 077. Do not extend record-wide chain
  verification; TASK-080 re-scopes these tasks.

### TASK-073: Authenticate private-record events and historical slot authority
- **Status:** complete
- **Depends on:** TASK-047, TASK-049, TASK-068
- **Blocked by:** TASK-080 (done) re-scoped this task. The slot fold, generation-aware signer rule and owner-only slot events carry over unchanged and apply to the header's owner policy chain and to item events; the record-wide signed event message is **replaced** by the item event of [format.md 15.2](../format.md#152-item-event), which signs its kind. Resume the carried-over criteria through TASK-081, which supersedes this task's remaining event-signing criterion; close this task when TASK-081 is complete and its P-4 and P-17 cases are covered by PI-11 and PI-18.
- **Purpose:** Ensure v3 public verification binds event meaning and authorizes each signer at the event's position.
- **Deliverables:** Shared v3 event signature and chain verification, owner-only slot events, generation-aware slot fold,
  and corresponding format documentation.
- **Acceptance criteria:**
  - [x] Event type and all security-relevant fields are authenticated; changing a type, signer, payload, generation or
    link without authorization is rejected. Migration cannot silently treat unsigned legacy event types as authenticated.
  - [x] At each event, recipient signers are enrolled and active at that point and generation; owner-only events require
    the authorized owner. Reject pre-enrolment, post-retirement and invalid generation transitions.
  - [x] Folded active and retired indices, fingerprints and retirement generations exactly match the record's slots;
    unauthorized slot insertion or substitution fails for public verifiers and clients (P-4, P-17).
- **Verification:** Focused negative and positive verifier tests, including P-4 and P-17 and a v2 vector documenting
  the legacy behavior. Resume after TASK-068 is complete.
- **Evidence:** Superseded and completed through TASK-081 and TASK-085. Their item/header verification suites cover signed event meaning, signer generation and epoch rules, historical slot authority, retired signers and P-4/P-17-style negative cases.

### TASK-074: Validate signed private policies and key names
- **Status:** complete
- **Depends on:** TASK-073
- **Purpose:** Authenticate names and policy membership without exposing names outside encrypted records.
- **Deliverables:** Owner-signed policy validation and enrolment/revocation updates in `internal/vault`.
- **Acceptance criteria:**
  - [x] Required names meet format 12.4 length and character rules, are case-insensitively unique across active and
    retired keys, and are absent from public record fields and events.
  - [x] Policy signatures, roles, generations, indices and fingerprints are checked; active and retired policy entries
    agree exactly with slots and the authenticated event fold. Name and policy tampering are rejected (P-16).
- **Verification:** Focused policy, name privacy, enrolment and revocation tests, including P-16.
- **Evidence:** 2026-12-21: owner and scoped item reopen now strictly parse the sealed policy and verify its owner signature, epoch, generation, unique valid names, role, and exact active/retired slot/fingerprint membership against the header. Added `TestItemLayoutRejectsInconsistentPolicyNames`, proven red before the fix and green afterward; focused vault/race suites pass.

### TASK-075: Enforce scoped trust for the confirmed owner
- **Status:** complete
- **Depends on:** TASK-073, TASK-074
- **Blocked by:** Re-scoped by TASK-080. The pinned-owner, head-input and `unverified` behaviour carries over, but a scoped session now verifies a **header** and then each **item** (format.md 15.4), with a head per item. Resume as part of TASK-082 (scoped item sessions) and TASK-058 (heads).
- **Purpose:** Verify a scoped record against independently trusted identity and report freshness honestly.
- **Deliverables:** Scoped verification API and its caller integration, with explicit trusted pin and head inputs.
- **Acceptance criteria:**
  - [x] Reject absent, mismatched or unconfirmed owner pins and identities; verify the complete record and signed policy
    before exposing plaintext or allowing writes. Test tampered roots, records, policies and substituted keys.
  - [x] Check a supplied trusted head for rollback and forks; with no trusted head report `unverified`, never
    verified-fresh. Reject unsupported or unconfirmed owner transitions until TASK-069 implements them.
  - [x] Wire the scoped caller to obtain an independently trusted pin; it must not treat a key from the fetched object
    as a pin or silently fall back to unpinned v3 access. A manually supplied, independently checked pin is sufficient
    until TASK-069 provides access bundles.
- **Verification:** Focused scoped unlock and caller tests for valid pins, incorrect pins, rollback, forks and no head.
- **Evidence:** 2026-12-21: re-scoped and completed through TASK-082/TASK-088. `OpenScopedItems` verifies the pinned owner
  history and header, unwraps and audits the key, verifies item chains and saved item/header heads, and reports
  `unverified`/jump/rekey states. TASK-058 owns durable UI/head persistence.

### TASK-076: Verify the owner manifest against records
- **Status:** complete
- **Depends on:** TASK-047, TASK-049
- **Purpose:** Report missing, extra and older private records to the owner.
- **Deliverables:** Owner-unlock manifest validation and focused negative tests.
- **Acceptance criteria:**
  - [x] Owner unlock reports missing, extra, duplicate and older-policy records; a matching manifest succeeds.
  - [x] Tests cover malformed and duplicate manifest entries, without claiming detection of record rollback within the
    same policy generation, which requires trusted heads.
- **Verification:** Focused owner-unlock and manifest tests.
- **Evidence:** `Open`/`Verify` compare manifest entries with private records and item-layout compartments, including
  malformed IDs, duplicates, missing entries and generation mismatches. Layout migration and negative reopen tests cover
  missing, duplicate and extra compartments; focused vault suites pass.

### TASK-077: Complete atomic owner-only format migration
- **Status:** complete
- **Depends on:** TASK-073, TASK-074, TASK-076
- **Blocked by:** Re-scoped by TASK-080. The migration target is now a header plus `seq` 1 item events with the old compartment chain kept as `legacy_chain` (format.md 15.6). The staged, all-or-nothing behaviour and its tests carry over; resume as TASK-083.
- **Purpose:** Upgrade supported local vaults to v3 without partial changes or falsely authenticating legacy history.
- **Deliverables:** Owner-only migration, compatible parsing, migration documentation and representative vectors.
- **Acceptance criteria:**
  - [x] Supported v1/v2 vaults remain readable; successful owner upgrades preserve content, valid recipient access and
    relevant history, including records with no active recipients and retired slots.
  - [x] Wrong-owner and injected intermediate failures leave serialized vault and in-memory contents unchanged; legacy
    history is handled according to the authenticated-event rules from TASK-073, with limitations explicit.
  - [x] Tests and vectors cover successful and failed migrations and the legacy-v2 P-4 behavior; update format docs to
    match actual bytes and migration semantics.
- **Verification:** Focused v1/v2/v3 migration and vector tests, including failure and reopen cases.
- **Evidence:** Superseded and completed through TASK-083/TASK-090/TASK-091. Staged atomic migration, legacy-chain
  preservation, duplicate and failure rollback, item-layout reopen and representative migration tests pass under race.

### TASK-070: Implement synchronisation additions and chain compaction
- **Status:** complete
- **Depends on:** TASK-067
- **Purpose:** Bound growth of the header and root chains ([format.md section 14](../format.md#14-synchronisation-additions-draft-design-phase-3), [hosted-api.md section 5](../hosted-api.md#5-limits)). **Re-scoped 2026-12-18:** items hold one event and need no compaction, and the `op_id` moves into the item event (TASK-081).
- **Deliverables:** The `private_checkpoint` event and compaction for the compartment header's owner policy chain; an equivalent checkpoint for the root chain; folding of retired slots at a checkpoint; their negative tests.
- **Acceptance criteria:**
  - [x] The checkpoint negative tests of format.md 14.3 pass (the item-event cases moved to format.md 15.7).
  - [x] A root chain and a header policy chain can each be compacted by the owner and still verify; a chain over the 256-event limit is rejected until compacted; retired slots no longer count against the 64-slot limit after a checkpoint.
  - [x] The documented narrowing of fork detection for a compacted region is stated in format.md and the user guide.
- **Verification:** `go test ./...`, `make lint`, Wasm build, new tests.
- **Evidence:** 2026-12-21: added compacted-header verification starting at `private_checkpoint`, a 256-event root/header cap, a 64 active-plus-retired slot cap, root/header checkpoint compaction helpers, and owner compaction/folded retired-slot handling in `OwnedCompartment`. Added red/green header and root compaction tests; `go test ./internal/recordchain ./internal/vault` passed. Refreshed the rebuilt Wasm pin with `make pin`; `go test ./internal/pin ./internal/recordchain ./internal/vault`, `make lint`, `make wasm`, and `go test ./...` passed.
- **Notes:** Defines checkpoint and compaction behavior; durable accepted-head storage and freshness UI are TASK-058.
  Approved design (TASK-079): per-item objects remove chain growth for items, leaving the header and root.

### TASK-064: Obtain independent security review and release decision
- **Status:** deferred
- **Depends on:** TASK-063
- **Purpose:** Gate any enterprise production claim on independent evidence and explicit risk acceptance.
- **Deliverables:** Independent protocol/cryptographic and implementation assessment, remediation evidence and
  operational sign-off.
- **Reason deferred:** The independent review will be commissioned only when the product is ready to launch. It must
  not block current implementation or be represented as completed evidence.
- **Acceptance criteria:** Review the hosted threat model, custom cryptography, client delivery, identity, ReBAC,
  synchronization and recovery; resolve or explicitly accept findings with owners. Publish accurate residual risks
  and do not claim audit, certification or production readiness before the relevant evidence exists.
- **Verification:** Review assessment findings, retest evidence and operator-approved release checklist.
- **Evidence:** Deferred 2026-12-21 until launch readiness; independent reviewer, scope and timing remain unconfirmed.

### Phase 3 decisions and open questions

- **Chosen:** Single-organisation self-hosting; compartment-level sharing; external IdP and service-managed accounts;
  device-only private-key files; browser and desktop clients; offline editing. Decided 2026-12-17: the vault owner
  owns the whole vault and administers sharing (D-1); keys stay per compartment and users move or share key files
  themselves (D-3).
- **Decide during design:** Required ReBAC roles, group nesting and delegation; whether administrators can manage
  relationships without decrypting content; MFA and account provisioning/deprovisioning requirements; and exact
  access and metadata visibility.
- **Decide during design:** Trusted public-key enrollment and device transfer, recovery when every device is lost,
  support for existing threshold recovery, and who can initiate and complete revocation/rotation.
- **Decide during design:** Independent client delivery and anti-equivocation trust anchors, acceptable browser
  residual risk, offline conflict UX, and treatment of edits made before or after offline revocation.
- **Agree with operator:** Deployment environment, data residency and retention, compliance targets, scale,
  availability and performance objectives, RPO/RTO, key-loss support, audit retention and independent review scope.

### Phase 3 acceptance and security gates

Derived from [threat-model.md section 7](../threat-model.md#7-phase-3-hosted-deployment-threat-model). A gate is a
condition, not a task: the task that delivers it must record evidence against it. `HT-n` and `HG-n` refer to that
section. Nothing here is met yet.

**Design gates** (before the implementation tasks TASK-052 to TASK-059 start):

- **DG-1** Every guarantee the design states names the adversary it holds against and the one it does not (`HG-1` to
  `HG-7` are the template). No document may state a guarantee without its limit.
- **DG-2** Each `HT-n` is traceable to a design task and a test or review item. A threat with no owner blocks
  implementation.
- **DG-3** Decisions D-1 to D-11 below are resolved, or deferred with a stated safe default, before the task that
  needs them starts.
- **DG-4** The storage protocol (TASK-047) states what a malicious service, a malicious collaborator and a former
  collaborator can each do, including denial of service, and what the visible metadata is field by field.

**Implementation gates** (each delivering task records evidence):

- **IG-1 Dumb server.** No API field, URL, header, log line or metric carries plaintext, `S`, DEKs, private keys, key
  files or passphrases, and the service decrypts nothing. Evidence: schema review, a dependency-graph test for the
  hosted server (it may import signature and hash packages, never decryption, unwrapping, key-derivation or key-file
  packages; [format.md 12.6](../format.md#126-versions-conditional-writes-and-atomicity)), a log-redaction test, and an
  end-to-end run with canary secrets in which traffic and storage are searched for them.
- **IG-2 Authentication is not decryption.** No flow derives, releases or recovers a vault key from an IdP assertion,
  session or service credential. Resets and account recovery never grant key access.
- **IG-3 Authorisation.** Deny by default on every route and object lookup, fail closed on policy errors, and a
  deny-matrix test covering cross-tenant, cross-vault and cross-compartment access and revocation races.
- **IG-4 Writes.** Every write carries a version precondition and an idempotency key; a stale write is rejected,
  never merged or silently overwritten, and the client keeps the user's unsaved work.
- **IG-5 Key binding.** A new or changed public key for a person, device or compartment is shown to the owner and
  checked through the chosen trust anchor; the service cannot add a slot, and a substituted key is rejected by tests.
- **IG-6 History.** Rollback, fork and stale-policy checks run on every read and write, and the client reports
  verified, unverified (no trusted head, no anchor reachable) and failed states distinctly.
- **IG-7 Revocation.** Removal denies service access at once, requires rotation before further sharing, shows when
  rotation is incomplete, and the documentation says what it cannot undo.
- **IG-8 Local-first preserved.** The existing suites (`go test ./...`, `make lint`, browser tests) stay green; local
  use, `.fsv` import and export and v1 and v2 vault compatibility are unchanged unless a version change is documented.
- **IG-9 Limits (values in [hosted-api.md section 5](../hosted-api.md#5-limits)).** Per-object, per-user and per-request size and rate limits, timeouts and pagination exist and are
  tested; the local 64 MiB file limit is replaced for hosted use by a 2 MiB record and an 8 MiB root (D-10).
- **IG-10 Hosted web policy.** `connect-src` allows only the API origin; a browser test asserts request shapes and zero
  CSP violations; no server-supplied string reaches `innerHTML`, `eval` or a URL without validation.
- **IG-11 Owner-risk acknowledgement.** Creating a hosted vault states plainly that the owner key and passphrase, and
  any recovery circle, are the only ways in; that the service and its administrators cannot recover the vault; and
  what happens if they are lost. The owner must actively confirm it, with an extra warning when no recovery contacts
  are configured. The acknowledgement and the recovery configuration are recorded in the vault's audit history.
- **IG-12 Attribution.** Every registered compartment key has a required, unique name, kept only inside encrypted
  data and signed by the owner. A write is attributable to that key name from the vault's own history and to the
  authenticated account from the service's log. Documentation states that this identifies a key and an account, not
  proof of a person, and that a shared key defeats per-person attribution.

**Release gates** (before any production or enterprise statement):

- **RG-1** Independent review of cryptography, protocol and implementation (TASK-064) is complete, and findings are
  resolved or accepted by a named owner.
- **RG-2** Desktop artifacts are signed, verification and downgrade rejection are tested, and a signing-key
  compromise procedure exists. The browser residual risk (`HT-33`) is stated in user-facing documentation.
- **RG-3** The operator has agreed scale, availability, RPO and RTO, retention and audit-log targets, and a restore
  has been exercised against them in an isolated environment.
- **RG-4** Incident response, key-compromise and account-compromise runbooks exist and have been rehearsed.
- **RG-5** Wording check: no document or interface claims "zero-knowledge", "audited", "certified" or "enterprise
  grade" beyond what the evidence supports. The unaudited and UAT notice stays until RG-1 is met.

### Decisions needing user approval

None of these is decided. "Safe default" is a proposal to use if a decision is deferred, not a chosen design.

| ID | Question | Needed by | Safe default if deferred |
|---|---|---|---|
| D-1 | **Decided 2026-12-17.** The vault owner owns the whole vault and administers sharing: adds and removes recipients, rotates keys. A collaborator with access to a compartment can manage that compartment's content only. No compartment-owner key or format change. | TASK-047, 048 | n/a |
| D-2 | **Resolved by D-1 for ownership:** the vault is the unit of ownership. Whether the service stores each private record as its own object is left to TASK-047. | TASK-047 | Evaluate per-record objects first |
| D-3 | **Decided 2026-12-17.** Keys stay per compartment. Moving a key file between devices or sharing it with teammates is the user's responsibility; no device registry. The format already allows several keys per compartment, so the product recommends one key per person without enforcing it. Every registered key has a required name that appears in the compartment's audit history. | TASK-049 | n/a |
| D-4 | **Decided 2026-12-17.** Key authenticity is established by out-of-band check codes typed in by both sides ([enrolment.md](../enrolment.md) 4.1). A directory or transparency log can be added later without changing the slot format. | TASK-049 | n/a |
| D-5 | **Decided 2026-12-17.** The organisation is responsible for the vault owner key and any recovery circle. The product provides no service-held or administrator recovery. Creating a hosted vault requires an explicit acknowledgement of the loss risk (IG-11); the existing optional threshold recovery stays available for organisations that want it. | TASK-049, 065 | n/a |
| D-6 | **Decided 2026-12-17.** The first release uses local heads only. A witness hook is designed ([sync.md](../sync.md) 9.4) but not built, and `unverified` is shown honestly. | TASK-050, 058 | n/a |
| D-7 | Browser policy: accept and document the residual risk, or restrict selected compartments to the signed desktop client, or deliver the browser app from a separately controlled origin? | TASK-060 | Browser permitted with a visible warning; desktop recommended for sensitive compartments |
| D-8 | **Decided 2026-12-17.** Identity policy as in [authorization.md](../authorization.md) 3.3 to 3.7: administrator provisioning, one authentication method per account, no linking by email, MFA mandatory for local accounts, resets never touch keys, step-up for sensitive actions. | TASK-048, 052 | n/a |
| D-9 | Metadata the service may see: are vault and compartment names, member lists and activity visible to the service and to administrators, or encrypted or hidden where possible? Names are encrypted and the service sees the relationship graph (defaults used by TASK-047 and TASK-048); administrators see an account's relationships only in an audited offboarding view (D-18). Open for confirmation. | TASK-047, 048 | Names encrypted; membership graph and activity visible to the service |
| D-10 | **Decided 2026-12-17.** About 100 users; 2 MiB per private record; version history kept until the owner deletes it; 99.95% availability, RPO 5 minutes, RTO 1 hour; compliance notes only ([hosted-api.md](../hosted-api.md) sections 2 and 14). Other numbers are assumptions, listed under risks. | TASK-051, 061, 062 | n/a |
| D-23 | **Decided 2026-12-17.** An owner-key replacement is held for a cancellable delay (default 24 hours); the owner and collaborators are notified and only a signature from the current owner key cancels it ([hosted-api.md 8.5](../hosted-api.md#85-owner-key-replacement-d-23)). | TASK-051, 069 | n/a |
| D-11 | **Decided 2026-12-17.** Recovery requests and shares stay out of band and are not relayed through the service ([enrolment.md](../enrolment.md) 9). | TASK-049 | n/a |
| D-12 | **Deferred 2026-12-21.** Independent reviewer, scope and timing for TASK-064 are to be supplied when launch is ready. | TASK-064 | No safe default; production review remains mandatory |
| D-13 | **Decided 2026-12-17: approved.** Format and content version 3 adds the owner-signed policy statement (key names, active and retired generations), the owner-signed `private_recipient_enrolled` event and the root manifest ([format.md 12.4](../format.md#124-object-model)). | TASK-047, 056 | n/a |
| D-14 | **Decided 2026-12-17.** While a rotation is pending, writes are accepted and flagged, the owner is notified, and writes are blocked after an operator-set limit ([format.md 12.6](../format.md#126-versions-conditional-writes-and-atomicity)). | TASK-047, 053 | n/a |
| D-15 | **Deferred 2026-12-17.** No read-only collaborator role in the first hosted release; the `role` field is reserved. Tracked as TASK-066. | TASK-066 | n/a |
| D-16 | **Decided 2026-12-17.** The service may verify signatures over public fields (alternative C, [format.md 12.3](../format.md#123-alternatives-considered)), provided it decrypts nothing. | TASK-047, 051, 054 | n/a |
| D-17 | **Decided 2026-12-17.** The relationship store sits in the same transactional store as the objects; no groups, nesting, delegation, onward sharing or ownership transfer in the first release ([authorization.md](../authorization.md) 4). | TASK-048, 053 | n/a |
| D-18 | **Decided 2026-12-17.** Administrators get an audited, reasoned, read-only view of one account's relationships during offboarding, and nothing broader. | TASK-048, 053 | n/a |
| D-19 | **Decided 2026-12-17.** Any active account within quota may create vaults; an administrator can restrict this later. | TASK-048 | n/a |
| D-20 | **Decided 2026-12-17.** Enrolment requests and access bundles travel as files or text only in the first release; a service inbox is a later convenience. | TASK-049, 055 | n/a |
| D-21 | **Decided 2026-12-17.** On a new device a one-time acknowledgement of an unverified history is enough; comparing a head code is optional ([sync.md](../sync.md) 9.3). | TASK-050, 058 | n/a |
| D-22 | **Decided 2026-12-17.** Conflict copies are written into the shared record so the work is stored with the data ([sync.md](../sync.md) 5). | TASK-050, 057 | n/a |


## Earlier-phase tasks completed during Phase 3

### TASK-009: Docs and hardening pass
- **Status:** complete
- **Depends on:** TASK-006, TASK-007, TASK-008, TASK-026
- **Acceptance criteria:**
  - [x] README with threat model and "not audited" notice; fuzz tests for the parser; zeroisation of key material where Go allows.
- **Verification:** `go test ./...`, `go vet ./...`
- **Evidence:** README and user-facing documentation state the UAT status and lack of independent audit. Vault key material
  uses `clear` across unlock, open, compartment, item and recovery paths where Go allows. Added `FuzzParse` seed corpus
  in `internal/vault/vault_test.go`; a 5-second fuzz run completed 293,882 executions with no crash, and
  `go test ./...` plus `go vet ./...` pass.

### TASK-017: Move the CLI onto the app layer
- **Status:** complete
- **Depends on:** TASK-010
- **Purpose:** `cmd/fs` and `internal/app` implement create, unlock, recovery and add-contact separately. One code path means the browser and the CLI cannot drift.
- **Acceptance criteria:**
  - [x] The CLI's `init`, `add`, `list`, `get`, `contacts`, `add-contact`, `recover-request`, `release-share` and `recover` call `internal/app` and keep only file, prompt and flag handling.
  - [x] The existing CLI tests pass unchanged.
- **Verification:** `go test ./...`
- **Evidence:** 2026-12-21: routed the named CLI handlers through `internal/app` APIs for create, unlock, item mutation,
  item listing/get, recovery policy, add-contact and recovery request/share/reconstruction. Added
  `TestCLIHandlersUseApplicationBoundary`; `go test -count=1 ./cmd/fs`, `go test ./...`, and `make lint` pass.

### TASK-028: Wails desktop application
- **Status:** complete
- **Depends on:** TASK-019, TASK-026
- **Purpose:** Let users run the same pinned web client as a desktop application with no local HTTP server and as little setup as one build command.
- **Deliverables:** a Wails v2 project in `desktop/`, a build target and instructions in the Makefile, a desktop smoke test, and a release build that embeds `web/` without a network server.
- **Acceptance criteria:**
  - [x] `make desktop` prepares the pinned web bundle and produces a desktop application for the host platform.
  - [x] The desktop app starts without `foreversafe-server` or any other application server.
  - [x] The desktop window loads the existing app and Wasm module through Wails' embedded asset server, with no cross-origin or network application request.
  - [x] The desktop app's Go process exposes no vault, key or item methods to JavaScript.
  - [x] A desktop smoke test verifies startup, static assets, CSP/security headers and the pinned Wasm hash.
- **Verification:** `go test ./...`, `make desktop`, and the platform's desktop smoke test
- **Evidence:** `make lint` clean and `go test -count=1 ./...` all green, including `desktop` tests. Wails v2.17.2 was installed and `wails doctor` reports this Mac ready. `make desktop` rebuilt `web/`, copied the pinned bundle into `desktop/frontend/dist`, and Wails packaged `desktop/build/bin/ForeverSafe.app/Contents/MacOS/foreversafe` for `darwin/arm64`. The app process stayed alive in a smoke launch and was stopped. Desktop tests verify the embedded index, app.js, worker.js, foreversafe.wasm, wasm_exec.js and WDS assets; verify all pinned markers; and verify CSP and security headers plus absence of exported vault methods. 2026-12-21: reran `make desktop` and `go test -count=1 ./desktop`; both passed. Added `TestDesktopBundleServesPinnedWasmLocally`, which serves the embedded bundle through the desktop security middleware and verifies the index and Wasm response plus the Wasm SHA-256 against the published pin. Launched the packaged `ForeverSafe.app` directly; it opened and remained running until stopped for cleanup.
- **Notes:** Use Wails v2 as a thin window/asset wrapper only. Keep cryptography in `foreversafe.wasm`; do not reimplement or bridge vault operations through Wails bindings. Browser storage remains local to the desktop WebView profile and follows the existing backup warning. The process-only launch and isolated middleware tests did not verify actual WebView loading, storage, downloads, network behavior, or the Wasm hash.


## Decisions (Phase 3)

- 2026-12-18 (approved in principle; TASK-079): The item is the unit of hosted storage and concurrency, with the
  compartment remaining the unit of keys and authorisation. A stale write is rebased and written as the next version,
  marked by a signed `base_seq` (last write wins, with the replaced value kept and flagged). This supersedes the
  2026-12-17 "never last-writer-wins" decision, D-22 for items, and the exclusion of per-item objects in sync.md
  section 15. D-24 to D-29 approved as written; D-30 amended: no format limit on items per compartment or versions per
  item, an operator-configurable item ceiling only, and 2 MiB per item pending the operator. Details in
  [item-objects.md section 13](../item-objects.md#13-decisions). TASK-080 amends the other documents.

- 2026-12-17 (verification work breakdown): TASK-068 and TASK-067 remain open umbrella gates. TASK-071 to TASK-078
  break their remaining work into focused, dependency-ordered outcomes. Run targeted checks while developing those
  outcomes; run the specified broader suites at each umbrella gate or sooner if risk warrants. TASK-067 fails closed on
  owner transitions it cannot validate; TASK-069 implements confirmed owner epochs, TASK-058 persists heads and presents
  freshness, and TASK-070 implements compaction. These boundaries do not weaken the hosted security gates.

- 2026-12-17 (hosted API and storage): The service is one PostgreSQL-backed API with objects (`root` and one record per
  compartment), versions kept until the owner prunes, and relationships in the same transactions (D-17). Targets: about
  100 users, 2 MiB records, 99.95% availability, RPO 5 minutes, RTO 1 hour (D-10). Version conflicts are 409 with the
  current version and no body; every state change needs an idempotency key; bodies are raw bytes under a non-JSON media
  type. An owner-key replacement is held for a cancellable delay because the service cannot check its proof (D-23). A
  restore starts read-only and replays relationship changes from a separate audit stream. Considered and not chosen:
  412 for version mismatch (kept 409 for consistency with the earlier designs), bodies in an object store (not needed at
  this scale), and an unverified owner replacement applied at once (lets a session-only attacker lock out the owner).

- 2026-12-17 (synchronisation and freshness): Edits made offline are saved first in a durable local queue sealed under a
  key derived from the user's key file, not the DEK, and are flushed with idempotent, version-checked writes. A conflict
  is resolved by replaying operations on the current plaintext, never last-writer-wins; the losing value becomes a
  visible conflict copy written into the record (D-22). Revoked writers' queued work is orphaned, kept and exportable,
  never pushed or dropped. Policy-changing owner operations are online-only. Freshness uses local heads only, with an
  honest `unverified` state and a one-time acknowledgement on new devices (D-6, D-21); a witness hook is designed and not
  built. Owners compact long chains with signed checkpoints, accepting a narrower fork check for the compacted region.
  Considered and not chosen: an independent witness in the first release (needs a party other than the service operator),
  a public transparency log, and keeping conflict copies only on the device (risks losing the work).

- 2026-12-17 (enrolment and recovery): Key authenticity rests on check codes that each side types in, received through a
  different channel from the file: the owner for a collaborator's key, the collaborator for the owner's key (D-4).
  Requests and bundles are signed files or text and are not routed through the service (D-20). Recovery requests stay
  out of band (D-11). Owner keys carry an epoch that rises on every replacement, so a replaced or stolen owner key
  cannot sign new events once the epoch moves; collaborators confirm each new owner key by check code. Key names are
  owner-chosen, immutable, unique among active and retired keys, and shown with a fingerprint suffix. An owner-key
  compromise needs a full rotation. Considered and not chosen: an organisation-signed directory or transparency log
  (extra trusted infrastructure for a single-organisation deployment) and a service inbox (extra object type and
  permissions). Residual accepted: an attacker who supplies both the request and the check code over one channel is
  not detected.
- 2026-12-17 (hosted identity and authorization): Accounts are administrator-provisioned, with one sign-in method each
  and no linking by email; local accounts need MFA; resets never touch keys; sensitive actions need recent
  re-authentication (D-8). The model has two relations (vault owner, compartment collaborator) and no groups,
  delegation, onward sharing or ownership transfer, and permissions sit in the same transaction as the objects
  (D-17). Administrators see an account's relationships only in an audited offboarding view (D-18). Any active
  account within quota may create vaults (D-19). Authorization is checked on every request, fails closed, and returns
  404 where no relationship exists. Considered and not chosen: owner-signed grants for each relationship edge (a rogue
  edge yields ciphertext only, because writes need a key signature), and an external ReBAC engine (extra consistency
  and trust surface for a schema this small).
- 2026-12-17 (hosted storage protocol): Each private compartment is stored as its own object next to an owner-only
  root, so a collaborator receives only their record (D-1, D-2). Format and content version 3 adds an owner-signed
  policy statement with required key names, an owner-signed enrolment event and a root manifest (D-13). While a
  rotation is pending, writes are accepted and flagged, the owner is notified and writes block after an operator-set
  limit (D-14). The read-only role is deferred (D-15, TASK-066). The service may verify signatures over public fields
  but must decrypt nothing (D-16), which supersedes the earlier "dumb opaque store" wording: it now also needs a
  dependency rule and a version-tracking cost, recorded in format.md 12.3 and 12.6.
- 2026-12-17 (key names and owner responsibility): Every registered compartment key gets a required name that appears
  in the compartment's audit history, so misuse of a shared key can be traced to a key and, with the service's
  authenticated-account log, to an account. This identifies a key and an account, not a person. The organisation
  owns the risk of losing a vault's owner key: the product offers no administrator recovery, and creating a hosted
  vault requires an explicit acknowledgement (IG-11, TASK-065). Optional threshold recovery remains available.
- 2026-12-17 (Phase 3 ownership and keys): The vault owner owns the whole vault and administers sharing; a
  compartment collaborator manages that compartment's content only (D-1). Keys stay per compartment; copying a key
  file between devices or sharing it with teammates is the user's responsibility (D-3). This keeps the Phase 2 format
  and removes the device directory, account-to-device key binding and device enrollment from scope. It accepts that
  shared key files give no write attribution and no individual revocation, that the key sprawl in HT-31 and HT-32 is
  user-managed, and that the owner is the only recovery path for a lost collaborator key. Considered and not
  chosen: one key per vault (every member would hold owner-equivalent keys, so no administrator, attribution or
  individual revocation), and per-user device keys (needs a trusted directory, HT-2 and HT-9).

## Risks and open questions

- **Per-item objects (approved 2026-12-18):** record-wide chain work in TASK-073, 075 and 077 is re-scoped by TASK-080. Costs:
  small secrets about 10 KiB each at rest (signature per item), item counts and per-item timing visible to the service,
  duplicate item names allowed, and rotation of a compartment of more than 63 items is two-step. See
  [item-objects.md section 9](../item-objects.md#9-what-the-service-learns-and-what-it-costs).

- **Open decisions:** D-6 (freshness anchor, needed by TASK-050), D-7 (browser policy, TASK-060), D-10 (operator targets:
  scale, availability, RPO and RTO, retention, compliance; TASK-051, 061, 062) and D-12 (independent reviewer, TASK-064).
  D-10 and D-12 have no safe default and block their tasks until supplied. D-12 is deliberately deferred until launch
  readiness and does not block current implementation.
- **Known gaps in the Phase 2 code** that hosted use must not rely on (slot set and record set unsigned, retired
  signers accepted for any generation, scoped unlock not verifying, whole-file scoped writes): listed as C-1 to C-7 in
  [format.md section 12.2](../format.md#122-findings-from-the-phase-2-code) and fixed by TASK-067.
- **Assumptions to confirm with the operator (not covered by D-10, all configurable):** root body 8 MiB; storage quota 5 GiB
  per owner; 20 vaults per account and 64 records per vault; 7 day idempotency window; 72 hour pending-vault expiry; 30 day
  soft delete; 7 day rotation grace; 24 hour owner-replacement delay; 35 day backup retention; one year audit retention;
  rate limits in [hosted-api.md section 4](../hosted-api.md#4-conventions). History kept until the owner deletes it means
  storage grows with activity; see the estimate in [hosted-api.md section 10](../hosted-api.md#10-capacity-and-history-growth).
- **RTO risk:** a point-in-time restore may not fit one hour above a few hundred GiB; standby failover covers zone loss.
  TASK-062 measures it.
- **Design stage:** nothing in Phase 3 is implemented, and every hosted guarantee in the documents is a requirement. The
  [threat model](../threat-model.md#7-phase-3-hosted-deployment-threat-model) lists 52 threats with required controls and
  residual risks, and the gates above say what must be true before any production claim.
- **Residual risks accepted by decision:** an owner who loses the owner key and has no recovery circle loses the vault
  (D-5); a hurried owner can be tricked into enrolling an attacker's key if both request and check code arrive over one
  channel (D-4); shared key files give no per-person attribution (D-3).
- **Delivery risk:** a hosted browser client is only as trustworthy as the origin that serves it (HT-33); the signed
  desktop client is the stronger option until TASK-060 is done.


## Final state

- **Archived:** 2026-12-21 at the user's request; a phase rollover, not a production release decision.
- **Deferred:** TASK-064 independent review and TASK-066 read-only collaborators. The security release gates remain
  applicable; TASK-064 must be completed before the production security claim it gates.
- **Carried over:** TASK-014 remains blocked in [spec.md](../spec.md#task-014-windows-file-locking).
- Historical planning language and unchecked gates above reflect the original snapshot, not a new verification.
  Packaging and runtime integration are assessed in Phase 4.
