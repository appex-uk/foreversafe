# Phase 2: Private compartments

> **Archived phase.** Complete. This file is a record: do not plan new work here. The phase index is in [spec.md](../spec.md#phases).
Task IDs: TASK-038 to TASK-045. Preceded by [phase-1-mvp.md](phase-1-mvp.md); followed by the current phase in [spec.md](../spec.md).


This is a plan, not implemented behaviour. Phase 1 compartments remain organisational only. Phase 2 adds an optional
private mode per compartment: the owner can access every compartment, while a compartment key file and passphrase
grant access only to that private compartment. Vaults may contain any mixture of open and private compartments.
The owner's existing vault-unlock path and recovery experience should be preserved where feasible, but the Phase 1
outer-format invariant no longer applies: a compartment-only key cannot open data that exists solely inside the
owner-encrypted content. The new format must make the encrypted private compartment and its access slots independently
accessible without disclosing the vault secret or other compartments.

Each private compartment has a random data encryption key (DEK), with an owner-accessible wrap and a separate wrap
for each compartment key. Adding a key should not require resealing compartment data. Removing a key must
automatically rotate the DEK, reseal that compartment and rewrap the new DEK for the owner and remaining keys before
an atomic save. Removing only a wrap is not revocation. No rotation can revoke already copied plaintext, DEKs or old
vault files; the UI must say so. The authenticated recipient information needed to rewrap remaining keys must be
available to the owner without requiring every holder's private key or passphrase.

Private compartment names, descriptions, item names, values, counts and timestamps must not be stored in plaintext.
The requested visibility target is UUID-only identification of inaccessible compartments, but the file can also
reveal structural information such as the number of records and slots, ciphertext lengths, and audit event types and
times. TASK-038 must define and minimise the actual observable metadata, including correlations and any size padding,
and must not claim UUID-only visibility unless the design achieves it. Legacy audit events already expose compartment
UUIDs and event types and times. Private events must never contain plaintext secret values or names.

Compartment-key sessions must be able to read and independently edit their own private compartment. Existing vaults
must upgrade automatically on owner unlock. The precise file and content version numbers and audit protocol still
need a reviewed design. A separate per-compartment audit chain is a candidate: it must prove authorisation and bind
the current ciphertext, key slots and history without giving a compartment holder the owner signing key or allowing
changes to other compartments. The local-first, no-server model remains; distributing files and verifying recipient key
fingerprints occur out of band. Hosted sharing, sync, ReBAC and new CLI compartment commands remain out of scope.

### TASK-038: Design private-compartment format and security tests
- **Status:** complete
- **Depends on:** TASK-037
- **Purpose:** Resolve the cryptographic and compatibility design before implementing key slots or changing the vault format.
- **Deliverables:** A proposed versioned format in `docs/format.md`, an updated `docs/threat-model.md`, decisions
  and unresolved user-facing choices in this specification, and a concrete negative-test and test-vector plan.
- **Acceptance criteria:**
  - [x] Define the owner-only and compartment-only unlock paths and the storage layout for open and independently
    accessible private records. Specify format and content versioning, strict parsing, size limits, nonce and randomness
    requirements, authenticated data, domain separation, key-file protection and authenticated recipient public keys.
  - [x] Specify how owner access, recovery, owner replacement and vault-secret rotation preserve access to every
    private compartment; specify migration from flat and 1.1 vaults, compatibility, failed-save behaviour and backups.
  - [x] Define the exact visible metadata and padding trade-offs, key enrollment and out-of-band fingerprint
    verification, automatic revocation, key loss and old-copy limitations.
  - [x] Resolve compartment-key session permissions with the user if needed and design authentication, history and
    rollback checks for all allowed operations. Define how owner and scoped sessions verify their respective authority
    and detect altered, replayed, substituted or deleted records and key slots; state freshness limits explicitly.
  - [x] Specify deterministic vectors and negative tests for wrong keys and passphrases, cross-vault and
    cross-compartment substitution, slot tampering, malformed inputs, private metadata exposure and revocation.
  - [x] Record design review and obtain user decisions on any blocking UX or permission choices before implementation.
- **Verification:** Review the proposed format and threat model against the existing v1 parser, audit, recovery and
  storage flows; check that each acceptance criterion has an explicit specification and test case.
- **Evidence:** User selected independent read/write access for a compartment key and automatic upgrade on owner
  unlock. The normative Phase 2 structure, wrapping, audit, migration, revocation and metadata limits are recorded in
  `docs/format.md` section 11 and threat cases are recorded in `docs/threat-model.md` section 6. No blocking UX
  decision remains: scoped holders may independently read/write only their compartment and owner unlock migrates
  legacy content automatically. This design is implementation-ready but is not an independently reviewed protocol.

### TASK-039: Implement compartment key files and bound key slots
- **Status:** complete
- **Depends on:** TASK-038
- **Purpose:** Establish independent compartment credentials and authenticated DEK wrapping.
- **Deliverables:** `internal/crypto` key-file and slot operations, deterministic vectors and focused tests.
- **Acceptance criteria:**
  - [x] Protected compartment key files and multiple recipient slots round-trip as specified; adding a recipient does
    not reseal compartment data.
  - [x] Wrong passphrases, wrong keys, altered slots and cross-vault or cross-compartment substitutions fail closed.
  - [x] Owner access and the public keys needed to rewrap remaining recipients are authenticated as specified.
- **Verification:** `go test ./internal/crypto`; relevant `js/wasm` tests.
- **Evidence:** Added compartment KEM/ML-DSA key pairs, v2 compartment key files and bound owner/recipient DEK wraps.
  `go test ./internal/crypto ./internal/app`, `go test -race ./internal/crypto ./internal/app`, Wasm test-binary
  compilation and `make lint` passed.

### TASK-040: Implement versioned private compartment records
- **Status:** complete
- **Depends on:** TASK-038, TASK-039
- **Purpose:** Make private records readable by the owner and their authorised compartment keys only.
- **Deliverables:** Versioned parsing, serialization, encryption and verification in `internal/vault`, with tests.
- **Acceptance criteria:**
  - [x] Owner opens all records; a compartment key opens only its own record, with open and private compartments
    coexisting. Private names, item names, counts, timestamps and values are not plaintext in the vault file.
  - [x] Tampering, malformed data, wrong keys and record substitution are rejected; tests measure the metadata
    exposure and padding actually specified by TASK-038.
  - [x] Existing v1 vaults remain readable and unsupported versions fail explicitly.
- **Verification:** `go test ./internal/vault ./internal/crypto`; targeted `js/wasm` tests.
- **Evidence:** Added v2 private-record JSON parsing, strict 4 KiB record sealing/opening, owner and recipient DEK
  access, duplicate-slot validation and tamper/substitution tests. `go test ./...`,
  `go test -race ./internal/vault ./internal/crypto`, Wasm test compilation and `make lint` passed.

### TASK-041: Implement migration and recovery compatibility
- **Status:** complete
- **Depends on:** TASK-040
- **Purpose:** Preserve existing secrets and owner recovery across the version transition.
- **Acceptance criteria:**
  - [x] Flat and 1.1 vaults migrate according to the approved trigger, preserving item identities, values, contacts,
    recovery settings and audit history; a failed migration or save leaves the stored source intact.
  - [x] Owner replacement, recovery and vault-secret rotation retain owner access to all private compartments and
    preserve authorised compartment access as specified.
  - [x] Old clients reject the new format rather than silently misinterpreting it; old backups remain usable copies
    and cannot be remotely revoked.
- **Verification:** Focused migration, recovery and rotation tests in `internal/vault` and `internal/app`.
- **Evidence:** Added atomic `MigrateToV2`, outer format 2 parsing, migration audit evidence, application migration
  entrypoint, and private owner-wrap rewrapping during vault-secret rotation. Migration, owner replacement,
  compartment recipient and retry tests pass. `go test ./cmd/foreversafe-wasm`,
  `go test -race ./internal/vault ./internal/app ./internal/crypto` and `make lint` passed.

### TASK-042: Implement scoped operations and audit verification
- **Status:** complete
- **Depends on:** TASK-040
- **Purpose:** Enforce the approved compartment-key permissions and audit boundaries.
- **Acceptance criteria:**
  - [x] Scoped sessions expose only operations authorised by TASK-038 and cannot read or modify another compartment,
    owner material, recovery configuration or recipient grants.
  - [x] All permitted changes and owner actions have the specified authenticated audit evidence; forged signers,
    record swaps, slot changes and stale or forked histories are rejected or warned as specified.
  - [x] Audit payloads contain no plaintext secret values or private names.
- **Verification:** Focused vault and application tests, including adversarial scoped-session and history cases.
- **Evidence:** Added recipient-only scoped sessions and owner/scoped private item operations, per-record ML-DSA audit
  chains, record-hash binding, authorised slot checks and private rollback/fork heads. `go test ./...`,
  `go test -race ./internal/vault ./internal/app ./internal/crypto`, Wasm test compilation and `make lint` passed.

### TASK-043: Implement automatic key revocation
- **Status:** complete
- **Depends on:** TASK-041, TASK-042
- **Purpose:** Revoke a compartment key from future versions without manual re-encryption.
- **Acceptance criteria:**
  - [x] Removing a key generates a new DEK, reseals only the affected private compartment, rewraps it to the owner
    and all remaining recipients, and commits the complete change atomically.
  - [x] The revoked key and previously recovered DEK cannot decrypt the new record; remaining keys and the owner
    can. Failures or concurrent updates leave the stored vault unchanged or report a conflict.
  - [x] Tests show that old vault copies and previously copied data remain accessible to former holders.
- **Verification:** Focused vault, storage and application tests covering revocation and failure injection.
- **Evidence:** Added owner-authorised DEK rotation, private record resealing, owner/remaining-recipient rewrapping,
  stale-policy conflict detection and private recipient-revocation audit events. `go test ./...`,
  `go test -race ./internal/vault ./internal/app ./internal/crypto`, Wasm compilation and `make lint` passed.

### TASK-044: Add private compartment client flows
- **Status:** complete
- **Depends on:** TASK-043
- **Purpose:** Let owners manage private access and compartment-key holders use their authorised scope.
- **Deliverables:** Application and Wasm APIs, web/desktop controls and browser tests.
- **Acceptance criteria:**
  - [x] Owners can create open or private compartments, generate or enroll protected compartment keys, verify
    fingerprints, add and revoke keys, and recover from failed saves without losing vault or key files.
  - [x] A compartment key and passphrase open only the approved scoped interface, with no display of private names
    or items from other compartments. Only operations approved in TASK-038 are offered.
  - [x] The UI explains owner access, backup and key-loss risks, automatic rotation, and the limits of revocation.
- **Verification:** Focused app, Wasm and browser tests; `go run ./cmd/foreversafe-pin -check web`.
- **Evidence:** Added owner private-compartment creation, compartment key generation/protection, recipient enrollment,
  scoped unlock/session APIs, private item operations and revocation controls in the application, Wasm and web UI.
  `go test ./...`, race tests, browser tests, Wasm build and web pin check passed.

### TASK-045: Verify and document Phase 2
- **Status:** complete
- **Depends on:** TASK-044
- **Purpose:** Verify the complete lifecycle and describe the actual guarantees and limitations.
- **Acceptance criteria:**
  - [x] Native, Wasm and browser tests cover owner and scoped unlock, migration, mixed modes, recovery, revocation,
    persistence failures and adversarial tampering.
  - [x] User and security documentation describe key handling, metadata exposure, older copies, rollback and the
    unaudited status accurately; format vectors match the implementation.
  - [x] Existing v1 behaviour and recovery tests remain green; outstanding platform-specific checks are reported.
- **Verification:** `go test ./...`, `make lint`, focused race tests, Wasm build and web integrity pin check.
- **Evidence:** Repository-wide, browser and race suites pass. The Wasm bundle is rebuilt and pinned; the browser
  suite covers owner/scoped unlock, migration, mixed item operations, persistence failure and rollback UI.
  Added deterministic private-record context/vector coverage and retired-recipient historical audit verification.
  Updated security, user-guide and Wasm documentation. No independent security audit or Windows runtime UAT is claimed.
- **Notes:** Remaining platform work is recorded in TASK-028: actual desktop WebView and Windows runtime behavior
  requires machine-specific UAT. Phase 2 implementation is complete for native, Wasm and browser verification.


## Decisions

- 2026-12-16 (Phase 2 permissions and migration): A compartment-key holder can independently read and edit that
  private compartment. Existing vaults upgrade automatically on owner unlock. Neither choice permits an unauthorised
  change to another compartment or avoids the need to distribute the changed file and handle offline conflicts.
- 2026-12-16 (TASK-038 format): Phase 2 uses outer vault format 2, a separate 32-byte DEK and independently
  encrypted/padded private record per compartment, KEM and signing recipient slots, separate compartment audit heads,
  and 4 KiB ciphertext bucketing. Legacy personal 1.1 content migrates as open. Compartment-only owner replacement
  requires cached authority or out-of-band confirmation.
- 2026-12-16 (TASK-040 records): Private compartment records use content version 2, 4 KiB XChaCha20-Poly1305
  ciphertext buckets, a separate owner wrap and authenticated recipient slots. Version 1 vault content remains
  readable; private plaintext is not emitted into the outer record JSON.
- 2026-12-16 (private compartments): Plan a separate Phase 2 with owner access to every compartment, optional
  compartment-specific protected key files, multiple keys per private compartment and automatic DEK rotation on
  revocation. This supersedes Phase 1's exclusion of compartment keys for Phase 2 only; the precise format and
  audit protocol require TASK-038. A removed recipient can still use any old vault copy and data already obtained.

## Risks and open questions

- **Phase 2 design (TASK-038):** Specify and review authenticated delegated writes, owner recovery transitions,
 metadata leakage, exact encodings and format versions. The former proposal of an external slot plus an unchanged
 owner-encrypted blob is insufficient for independent access.

## Final state

- **Status:** complete. Native, Wasm and browser verification passed; platform UAT is tracked by TASK-028 in the [Phase 3 archive](phase-3-hosted-enterprise-vault.md#task-028-wails-desktop-application).
- **Archived:** 2026-12-17
