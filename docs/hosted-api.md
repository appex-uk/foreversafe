# Hosted API and storage: design

> **Amended 2026-12-18 (TASK-080)** for per-item objects, [item-objects.md](item-objects.md) D-24 to D-30: the vault
> stores `root`, one `compartment.<c>` header and one `item.<c>.<i>` object per secret. Where this document says
> "record" it now means the header plus its items unless a section says otherwise.

**Status: design; the hosted implementation is incomplete and is not production-ready.** Atomic commits currently
support puts of `root` and `item.*` only. Header puts, deletes, rotation or repair preconditions, and multi-entry vault
creation return 503. Root-only vault creation is atomic and idempotent, but full hosted conformance remains incomplete;
it must not be relied on for production. Root creation, PUT and supported
commits require strict JSON without duplicate keys, `format: "foreversafe-vault"`, version 1, 2 or 3, a `created`
integer from 0 to 2^53-1, and a canonical unpadded base64url `vault_id` encoding the same 16 bytes as the
lowercase-hex path ID. They also require correctly encoded and sized owner keys and wrap, and a consistent recovery
policy: 0-of-0 or 2-to-16 shares with threshold at least 2 and no greater than the total, a nonzero share-set ID,
ordered share indices, and correctly sized fingerprints and wrapped shares. Unknown fields in owner, recovery and
share objects are rejected. The content envelope must have a 24-byte nonce and ciphertext consisting of one or more
4 KiB buckets plus a 16-byte tag, encoded as unpadded base64url, with no unknown fields. The audit must be nonempty,
with consecutive sequences from zero, `vault_created` only first, recognized event types, nonnegative times,
32-byte hashes, nonempty signatures, payloads no larger than 8192 bytes and strictly decoded event fields.
Event payloads must follow their type's encoding and policy rules, and each `prev` must match its predecessor's
event hash (or be zero for the first event). Case aliases of known root fields are rejected.
Invalid public fields return 422 `invalid_object`, an unsupported integer version returns 422
`unsupported_version`, and a different ID returns 422 `vault_id_mismatch`. Audit signatures, the final owner signing
key, the latest content hash, the signed recovery policy, and the latest replacement's owner KEM key must agree with
the root. Invalid signatures return 422 `unauthorised_signer`; a content hash mismatch returns 422
`body_hash_mismatch`. These checks apply to cached retries too,
so older experimental records with invalid roots may no longer replay. On updates, the current stored root is
revalidated, the proposed audit chain must extend its head, and owner public keys must not change without a replacement.
Newly appended owner replacements return 503 `owner_replacement_unavailable` until the held protocol is implemented.
Historical replacements are accepted during initial root imports and in subsequent extensions. Exact cached retries
replay their prior result without applying a new write. Existing stored roots are not proactively scanned.
Public verification cannot establish an external trust anchor on import or verify secret-dependent replacement
proofs. The encrypted owner wrap and recovery shares are not signed by the root audit chain, and the replacement gate
does not contain all malicious changes to them. Root writes verify the full chain while holding write locks; throughput
has not been measured. The hosted service must not be used in production. When the experimental
in-memory authorization store is configured, supported object PUTs, atomic root creation and commits hold its read
lock through publication or PostgreSQL commit, so policy changes on that same store wait for an in-flight write.
Object GET and version reads also hold the lock through their reads. Version history is currently owner-only:
collaborator item history returns 403 until the relationship-time boundary is implemented. Root access, header writes,
commits and version history also verify the stored vault owner. PostgreSQL collaborator object reads and item writes
require an active `hosted_relationships` row in addition to the in-memory policy; they hold a shared row lock through
the transaction, including cached write retries. An update of that row in another database transaction is ordered
against those operations, but the collaborator-management API does not yet create or remove these rows or mark rotation
pending. Without a persisted relationship PostgreSQL collaborator access is denied. Account state and the remaining
policy are still in-process, not durable or shared across service instances; other operations are not uniformly
authorized, and the global lock can delay policy changes while database operations wait. The owner policy must already exist for the new
vault; policy creation is not atomic with storage. Retries of
single-entry vault creations made by the previous experimental implementation are not compatible with the new
idempotency record. The existing item authorization, public-field and
change-feed paths still require conformance work. PostgreSQL item puts and supported commits now atomically advance
the compartment counter, record the event hash and kind on the object and the event hash on the version, and append a change entry.
They reject a fenced compartment or a different policy generation; strict responses include the assigned change
sequence, or report 423 `restore_fence` or 409 `stale_policy` with the current generation. Cached PostgreSQL item
writes created before change sequences were stored return 503 rather than replaying a fabricated sequence.
Existing item rows are not automatically backfilled, the in-memory backend still returns zero for item write sequences, and the
strict change-feed endpoint remains unavailable. A PostgreSQL-only internal reader pages the latest item metadata,
including tombstones, with a compartment head, cursor, restore epoch and `has_more`; it rejects invalid cursors,
changed epochs, and unreconciled object, version or change-entry metadata. It holds the experimental authorization
lock, an active collaborator relationship row when applicable, the vault, service state and compartment read locks
through its transaction. An owner-only internal maintenance method can index completely unindexed latest item versions
in a single transaction, checking their identity, body and stored metadata and rejecting ambiguous or partially indexed
rows. It assigns new sequences in object-ID order, not original write order; it neither reconstructs old change history
nor verifies historical signatures. It is not exposed as an API or operational command, and may hold database locks
for the full compartment scan. The internal reader is not a production-ready feed: reconciliation of other inconsistent
states, durable authorization and full restore and audit semantics remain incomplete. Header and item writes check that the embedded vault ID matches the
lowercase-hex path ID, including on cached retries; existing stored objects are not retrospectively checked.
The contract is [api/vaultapi/openapi.yaml](../api/vaultapi/openapi.yaml)
(shared components in [api/baseapi/base.openapi.yaml](../api/baseapi/base.openapi.yaml)). This document explains it and
specifies what the contract cannot: limits, the storage and transaction design, retention and the service-safe code
boundary. It builds on [format.md section 12](format.md#12-hosted-storage-and-synchronisation-draft-design-phase-3),
[authorization.md](authorization.md), [enrolment.md](enrolment.md), [sync.md](sync.md) and
[threat-model.md section 7](threat-model.md#7-phase-3-hosted-deployment-threat-model).

## 1. Decisions that shape it

| ID | Decision |
|---|---|
| D-10 | **Operator targets, decided 2026-12-17:** about 100 users; 2 MiB per private record (**reinterpreted 2026-12-18 as 2 MiB per item**, to be confirmed with the operator, [item-objects.md D-30](item-objects.md#13-decisions)); version history kept until the owner deletes it; 99.95% availability, RPO 5 minutes, RTO 1 hour; compliance notes only (section 14), nothing required yet. |
| D-16 | The service verifies signatures over public fields and decrypts nothing (format.md 12.6). |
| D-17 | The relationship store shares the object store's transactions (authorization.md 4.2). |
| D-23 | **Decided 2026-12-17:** an owner-key replacement is held for a cancellable delay (section 8.5). |

Numbers not covered by D-10 (root size, quota, retention periods, rate limits) are **assumptions** for a service of this
size. Each is server configuration advertised by `getLimitsV1`, so changing one needs no API change. They are marked
*assumption* below and listed in the [Phase 3 archive](phases/phase-3-hosted-enterprise-vault.md#risks-and-open-questions).

## 2. What D-10 implies

| Target | Consequence |
|---|---|
| About 100 users | One PostgreSQL primary and a standby is enough. Object bodies can live in the database (`bytea`), which keeps bodies, versions and relationships in one transaction (D-17). A second storage tier is a later change if scale grows. |
| 2 MiB per item | Item ciphertext at most 2 MiB; plaintext at most 2 MiB minus 4 KiB (the 4 KiB bucket rule). Values are base64 inside the plaintext JSON, so a single document is limited to about 1.5 MB. The Phase 2 local limit is 32 MiB, so **a vault with a larger private item cannot be imported as is**; TASK-059 must report this before upload and offer to leave it local. A compartment has no total size limit of its own; the storage quota and the operator's item ceiling bound it. Open compartments live in the root and are bounded by the root cap (section 5). |
| History kept until the owner deletes it | Storage grows with every edit, because each version is one signed item event (about 10 KiB for a small secret), not a whole compartment. Quota counts history, usage is visible, and the owner can prune (section 10). Deleted ciphertext persists in backups until they expire. |
| 99.95% availability | At most about 4 h 23 min of downtime a year. At least two stateless API instances, a synchronous standby in another zone, rolling deploys, and **backward-compatible schema changes** (add, migrate, then remove). Clients queue edits while the service is down (sync.md). |
| RPO 5 minutes | Continuous WAL archiving with a 60 second archive timeout, plus the standby. Point-in-time recovery bounds loss to the archive lag. Restores lose recent writes, including relationship changes: see 11.2. |
| RTO 1 hour | Zone or node failure is met by promoting the standby (minutes). A point-in-time restore for corruption or operator error is bounded by data size; at the capacity in section 10 it must be measured, and it may not fit one hour beyond a few hundred GiB. TASK-062 measures it. |

## 3. Operations and who may call them

Authorization is evaluated on every request (authorization.md 4.3). "Step-up" means authentication within the last five
minutes (authorization.md 3.5), signalled by 401 with `WWW-Authenticate: Bearer error="insufficient_user_authentication",
max_age=300` and code `step_up_required`. An account with no relationship to the vault gets 404. An account with a
relationship to a compartment but not the permission gets 403. For vault-level operations a collaborator gets 404.

| operationId | Method and path (under `/api/v1`) | Allowed | Step-up | Matrix row |
|---|---|---|---|---|
| `getLimitsV1` | GET `/limits` | any active account | no | |
| `lookupAccountV1` | POST `/account-lookups` | any active account, 10 a minute | no | A-21 |
| `listVaultsV1` | GET `/vaults` | any active account | no | |
| `createVaultV1` | POST `/vaults` | any active account within quota (D-19) | no | Create a vault |
| `getVaultV1` | GET `/vaults/{v}` | owner | no | |
| `deleteVaultV1` | DELETE `/vaults/{v}` | owner | yes | Delete a vault |
| `restoreVaultV1` | POST `/vaults/{v}/restore` | owner | yes | |
| `activateVaultV1` | POST `/vaults/{v}/activate` | owner | no | |
| `commitV1` | POST `/vaults/{v}/commits` | owner | when an entry deletes an object | |
| `cancelOwnerReplacementV1` | POST `/vaults/{v}/owner-replacement/cancel` | anyone with a valid owner-key signature | no | |
| `listObjectsV1` | GET `/vaults/{v}/objects` | owner (root and every header), collaborator (their headers) | no | |
| `listCompartmentChangesV1` | GET `/vaults/{v}/compartments/{c}/changes` | owner, collaborator of `{c}` | no | item list and change feed |
| `getObjectV1` | GET `/vaults/{v}/objects/{o}` | `root`: owner. `compartment.*`, `item.*`: owner or collaborator | no | root, header and item read |
| `putObjectV1` | PUT `/vaults/{v}/objects/{o}` | `root`, `compartment.*`: owner. `item.*`: owner or collaborator with a valid key signature (create and update) | no | root and header commit, item write |
| `deleteObjectV1` | DELETE `/vaults/{v}/objects/{o}` | owner, `compartment.*` only | yes | compartment delete |
| `listObjectVersionsV1`, `getObjectVersionV1` | GET `.../versions[/{n}]` | owner (all); collaborator (`item.*`, versions written after their relationship began, no author ids) | no | history |
| `pruneObjectVersionsV1` | DELETE `.../versions` | owner; never the latest version or one inside the retention floor | yes | |
| `listCompartmentAuditV1` | GET `/vaults/{v}/compartments/{c}/audit` | owner | no | restore repair evidence |
| `listCollaboratorsV1` | GET `/vaults/{v}/compartments/{c}/collaborators` | owner | no | |
| `addCollaboratorV1`, `removeCollaboratorV1` | PUT, DELETE `.../collaborators/{a}` | owner | yes | relationships |

There is deliberately no restore operation, no endpoint that reads or writes anything but opaque objects and
relationships, and no endpoint that accepts a secret. Account, session and credential management belong to the
authentication API of TASK-052, not to this one.

## 4. Conventions

**Versioning.** `/api/v1`. Within v1 only additive changes (new optional fields, new endpoints, new problem codes).
A breaking change is `/api/v2` served alongside. Format versions are negotiated separately through
`supportedFormatVersions` in `getLimitsV1`; a client must not write a format version the service does not list.

**Authentication.** A bearer access token (desktop) or the `__Host-fs_session` cookie (browser). It authenticates only.
Cookie sessions must send `Csrf-Token` on every unsafe request (403 `csrf_invalid` otherwise) and use
`SameSite=Strict`, `Secure`, `HttpOnly`. No token appears in a URL (HT-12).

**Object bodies.** `application/vnd.foreversafe.object`: UTF-8 JSON as defined in format.md, returned and stored byte for
byte. The type is deliberately not JSON-suffixed. This matters: oapi-codegen decodes any `+json` media type into a Go
value and re-encodes it, which would change the stored bytes; verified while writing this contract. With this type the
generated strict server hands the handler a raw `io.Reader` for requests and responses.

**Conditional writes.** Update with `If-Match: "<version>"`, create with `If-None-Match: *`. Missing headers are 428
`precondition_required`. Malformed or simultaneous preconditions are 400 `invalid_input`. Object ETags are quoted;
clients of earlier experimental servers that accepted unquoted versions must use the documented quoted form.
A mismatch is **409**, not 412, with the version observed by the rejected write as `currentVersion` in the problem body. This is a deliberate
choice: it matches the rest of these documents, covers commit entries and "already exists" with one status, and clients
need one handler. A client treats 409 as "fetch, verify, rebase" (sync.md 5). A body is never returned on 409, so a
conflicting write reveals no content.

**Idempotency.** Every state-changing request carries `Idempotency-Key` (22 to 64 characters of base64url). The service
stores, per account, the key, a SHA-256 of the canonical request (method, path, selected headers, body) and the result,
inside the same transaction as the write (section 7). A repeat with the same key and request returns the stored result
without a second effect. The same key with a different request is 422 `idempotency_mismatch`. Keys are kept for the
idempotency window (*assumption:* 7 days). After the window a retry gets 409 and the client reconciles from the chain
(sync.md 4.2, S-6).

**Pagination.** `page` (from 0) and `size` (1 to 100, default 20) in the query; responses are
`{content, totalElements, page, size}`. Version-history totals count all retained versions, including when the
requested page is empty. Vault, object and version lists reject out-of-range pagination with 400. Separate page
requests do not share a snapshot, so concurrent writes or pruning may change later pages.

**Errors.** RFC 9457 `application/problem+json` with `type` (`urn:foreversafe:problem:<code>`), `title`, `status`,
`detail`, `instance`, `traceId` and the stable `code`. `detail` is a fixed sentence and never contains object content, key
names, account identifiers beyond the caller's own, tokens or request bodies (HT-41). Section 9 lists the codes.

**Rate limiting.** 429 with `Retry-After`. *Assumed defaults for about 100 users, per account:* 300 requests a minute,
60 object writes a minute, 10 account lookups a minute, 5 vault creations an hour; plus a per-address limit of 600
requests a minute. Authentication endpoints have their own limits (TASK-052).

**Timeouts and sizes.** The design requires a 30 s request body read timeout and a per-route body size cap
(section 5). The injected strict commit and create-vault routes enforce a 32 MiB cap on the complete encoded request
body before JSON decoding, including requests without a known length.
Strict and legacy object PUT enforce the item, root and header body caps below, including for requests without
a known length. Bodies over these caps return 413 `too_large` without being stored. Other route limits and timeouts
remain incomplete. Create, commit and object PUT requests are buffered in memory; concurrency limits are not yet enforced.
Responses stream stored bytes.

**Cache and transport.** TLS 1.2 or later with HSTS. Object responses are `Cache-Control: no-store`. `ETag` is the version
and is for conditional requests, not for caching.

## 5. Limits

All values are returned by `getLimitsV1`. Rows marked *D-10* were decided; the rest are *assumptions*.

| Limit | Value | Basis |
|---|---|---|
| Item ciphertext | 2 MiB (2,097,152 bytes) | D-10, reinterpreted per item (item-objects.md D-30; confirm with the operator) |
| Item body (the JSON object) | 3 MiB | ciphertext 2 MiB is about 2.8 MiB of base64; signature about 4.4 KiB; headroom |
| Compartment header body | 8 MiB | assumption; up to 64 slots about 0.4 MiB; the owner policy chain of 256 events about 1.2 MiB; at most four retained cutover lists, each about 1 MiB as JSON at 10,000 items; the ladder and sealed policy |
| Root body | 8 MiB | assumption. The root holds the sealed contacts and open compartments (including their documents) and the owner chain |
| Policy-chain events per header | 256 | assumption; one event is about 4.8 KiB as JSON. Beyond this the owner compacts with a checkpoint (format.md 14.2, header only); a write that would exceed it is 422 `chain_too_long`. **Items have no chain to bound**: each holds one event |
| Slots per compartment, active plus retired | 64 | assumption; about 5.8 KiB each. Retired slots are kept for history, so long-lived compartments need compaction to fold them (TASK-070) |
| Collaborators per compartment | 32 | assumption; half the slot cap so retirement has room |
| Items per compartment, tombstones included | 10,000 | assumption. An operator ceiling advertised as `maxItemsPerCompartment`, not a format limit (D-30). It bounds the header's cutover lists and the item list |
| Change-feed page | 1,000 entries | assumption; about 100 bytes each |
| Prune retention floor | 30 days | assumption; versions younger than this, and the latest version of every item, cannot be pruned |
| Compartments per vault | 64 | assumption |
| Vaults per account | 20 | assumption |
| Entries per commit | 64 | assumption |
| Commit request body | 32 MiB (about 24 MiB of objects after base64) | assumption. Larger imports use a pending vault and several commits |
| Storage quota per owner, including all retained versions | 5 GiB | assumption (section 10) |
| Idempotency window | 7 days | assumption |
| Pending-vault expiry | 72 hours | assumption |
| Soft-delete retention | 30 days | assumption |
| Rotation grace for collaborator writes (D-14) | 7 days | assumption |
| Owner-replacement delay (D-23) | 24 hours | assumption |

Limit failures are 413 `too_large` (bytes), 413 `quota_exceeded` (storage), 422 `chain_too_long`, or 409 `limit_reached`
for counts, never a truncation.
The current memory and PostgreSQL item-create paths count existing items, including tombstones. At capacity, a new
item is rejected with `limit_reached`, while creating an existing item returns `version_conflict`. The memory-store
strict PUT/commit and legacy PUT paths have focused boundary tests; this does not establish full R-12 conformance.

**Configurable ceilings and protocol maxima.** `getLimitsV1` may advertise lower values than the fixed numbers in the
OpenAPI schemas (64 entries per commit, 1,000 entries per change page), never higher; those schema values are protocol
maxima, and the advertised ones are the operator's configuration. A v3 `.fsv` is limited to 512 MiB (format.md 15.6), not
the 64 MiB of v1 and v2.

**Root chain growth.** Each root write by the owner adds an event of about 4.8 KiB, and the checkpoint of
format.md 14.2 does not cover the root. At the 8 MiB root cap a heavy owner could exhaust the chain budget. A root
checkpoint is therefore needed before long-lived hosted vaults (new work in TASK-070). Item edits no longer touch the
root or the header, so only owner policy changes grow these chains.

## 6. Service-side checks, mapped to responses

The checks of format.md 15.5 run after authorization and the version check, inside the write transaction (7.2 step 5),
against the stored state read under the compartment and object locks. The body has already been fully read and size
checked before the transaction opened.

| Check | Fails with |
|---|---|
| Body is not strictly valid for the object kind, an unsupported version, a vault id or compartment id that differs from the path, an item id that differs from the object id | 422 `invalid_object`, `unsupported_version`, `vault_id_mismatch` |
| Size over a limit, or a header policy chain over its limit | 413 `too_large`, 422 `chain_too_long` |
| An item event whose `seq` is not the stored `seq` plus one, or whose `prev` is not the stored event hash (a first write must be `seq` 1 with a zero `prev`) | 409 `version_conflict` when the `If-Match` version is stale; 422 `chain_not_extension` when `If-Match` is right but `prev` or `seq` is wrong |
| A header whose owner policy chain is not the stored chain plus new events (or an owner compaction, format.md 14.2) | 422 `chain_not_extension` |
| An item event's `policy_generation` differs from the header's | 409 `stale_policy` with `currentGeneration` |
| A new event's signature does not verify, or its signer is not an active slot of the header (or the owner key of the current epoch), or an owner-only kind (`rekey`) or a header write is not owner-signed | 422 `unauthorised_signer` |
| An owner-signed event has a lower owner epoch than the vault's, or the epoch moves other than by one `owner_replaced` | 422 `owner_epoch_stale` |
| `Slots`, `RetiredSlots` or `policy_generation` in a header differ from what the owner-signed events fold to | 422 `slot_set_mismatch` |
| `SHA-256(nonce \|\| ciphertext)` is not the event's `body_sha256` field; a tombstone or empty `rekey` carries a body | 422 `body_hash_mismatch` |
| A header that raises the generation arrives with `expectedChangeSeq` that no longer matches, or with an `expectedEpoch` that no longer matches | 409 `version_conflict`; 409 `epoch_changed` with `currentEpoch` |
| A header that raises the generation arrives by `putObjectV1`, or by `commitV1` without both `expectedChangeSeq` and `expectedEpoch` | 422 `use_commit`; 422 `precondition_missing` |
| An item event whose kind is not a valid transition from the stored event's kind (an empty `rekey` after a live item, or a body `rekey` after a tombstone) | 422 `invalid_transition` |
| A write to a compartment fenced after a restore (11.2) | 423 `restore_fence` |
| `DELETE` of an `item.*` object | 422 `use_tombstone` |
| A prune that would delete a latest version or one inside the retention floor | 409 `retention_floor` |

For the root the checks are the same where they apply: the owner chain extends the stored chain, signatures verify against
the owner key of the stated epoch, and the content hash recorded by the latest event matches the sealed content. The
service never checks the secret-dependent `owner_replaced` proof (F-7); section 8.5 explains how that gap is contained.

These checks protect against faulty or malicious clients. A compromised service can skip them, so clients repeat every
check (format.md 12.5, 15.4).

## 7. Storage and transactions

PostgreSQL, used with the repository's usual tooling (`sqlc`, `golang-migrate`). Bodies are stored in the database,
which is adequate at this scale and keeps one transaction boundary (D-17).

### 7.1 Tables

| Table | Key | Holds |
|---|---|---|
| `vaults` | `vault_id` | owner account, state (`pending`, `active`, `suspended`, `deleted`, `orphaned`), `created_at`, `deleted_at`, `purge_after`, `pending_expires_at`, `pending_owner_replacement` (a held request, its hash and activation time) |
| `compartments` | `(vault_id, compartment_id)` | `change_seq` (the change feed counter), `policy_generation`, `owner_epoch`, `slot_state` (the folded active and retired slots), `rotation_pending_since` (the removed-collaborator write grace), `reseal_remaining` (items below the current generation), `restore_fence`, `items_count`, `last_audit_seq`. The row the compartment lock is taken on |
| `objects` | `(vault_id, object_id)` | current version, state, body hash and size, kind (`root`, `compartment`, `item`), for items the latest `event_hash`, `event_kind` and `change_seq`, for headers the policy chain summary (`chain_seq`, `chain_head`), `updated_at` |
| `object_versions` | `(vault_id, object_id, version)` | `body bytea`, body hash, size, `event_hash`, `author_account_id`, `operation`, `created_at`. **Append only**: the application role has no `UPDATE` right, and `DELETE` only through the prune and purge paths |
| `relationships` | `(vault_id, compartment_id, account_id)` | `added_by`, `added_at`, `removed_at` (null while active). Rows are never deleted, so history survives. `added_at` bounds the versions a collaborator may read |
| `service_state` | one row | `restore_epoch`, allocated from the audit stream by the restore procedure (11.2), so repeated restores of one backup never share an epoch |
| `idempotency_keys` | `(account_id, key_hash)` | request hash, stored result, `expires_at` |
| `accounts` quota row | `account_id` | `storage_bytes`, maintained transactionally. The identity tables belong to TASK-052 |

`slot_state` in `compartments` lets the service verify an item write without parsing the header: the signer must be in
the active slot set for the header's current generation. An item write verifies one ML-DSA-65 signature and one SHA-256
over at most 2 MiB and compares `seq` and `prev` with the stored event; there is no chain to re-derive.

### 7.2 Write transaction

1. Authenticate and authorise from request state; read and size-check the body; compute the request hash. No object lock is
   held yet.
2. `BEGIN` at READ COMMITTED. Insert the idempotency row `ON CONFLICT DO NOTHING`. If a row exists: compare the request hash;
   equal returns the stored result, different is `idempotency_mismatch`. Concurrent duplicates block on the unique index
   until the first commits.
3. Lock, in this fixed order, which is also the order every other transaction uses:
   1. the **relationship row** `FOR SHARE` (collaborator) or the **vault row** `FOR SHARE` (owner), re-checking that it is
      active and that the account is `active` and the vault not suspended or deleted;
   2. the **compartment row** `FOR UPDATE` (every write to a header or an item of that compartment, and every rotation),
      which serialises item writes against a rotation and assigns the next `change_seq`; the header generation and
      `slot_state` are read only **after** this lock is held. A write to the root takes no compartment lock;
   3. the **object rows** `FOR UPDATE` in ascending `(vault_id, object_id)` order;
   4. the **owner's quota row** `FOR UPDATE`, last.
   A multi-object commit locks the compartment rows it touches in ascending order before any object row.
4. Compare the expected version (and, for a rotation, `expectedEpoch` and `expectedChangeSeq`) with the stored values;
   else rollback and 409.
5. Run the public-field checks of section 6 against the locked state.
6. Quota: `storage_bytes + new_size` must not exceed the quota; else rollback and 413 `quota_exceeded`.
7. Insert `object_versions`, update `objects` and `compartments.change_seq`, `storage_bytes`, store the idempotency result,
   and `COMMIT`.

### 7.3 Revocation, rotation and deprovisioning

Removing a collaborator takes the relationship row `FOR UPDATE`, sets `removed_at`, then takes the **compartment row**
`FOR UPDATE` and sets `rotation_pending_since` if unset, in one transaction. Because writers hold the relationship row
`FOR SHARE` first, a write and a removal are strictly ordered by the database (authorization.md C1): if the removal commits
first the write fails; a read already in flight completes. Deprovisioning an account does the same for every relationship it
has, in one transaction, in ascending key order.

A commit that raises a compartment's `policy_generation` clears `rotation_pending_since`, which is only the **write-grace
flag** for a removed collaborator. Resealing is tracked separately: `compartments.reseal_remaining` counts every item,
live or tombstoned, still below the current generation, is set by the header commit and decremented by each `rekey`, and is
what the owner client shows as "rotation incomplete" (item-objects.md section 7). After the rotation grace,
collaborator writes to a compartment with `rotation_pending_since` are rejected with 423 `rotation_overdue` (D-14); until
then they succeed and the response carries `Foreversafe-Rotation-Pending: true`. A write at the **old** generation is
refused as 409 `stale_policy` as soon as the new header commits, whatever the grace (item-objects.md section 7).

### 7.4 Multi-object commit

All entries in one transaction: compartment rows then object rows locked in ascending order (7.2 step 3), versions
checked, public checks run, quota applied once. Any failure rolls back everything. A rotation is one such commit of the
root and the header, conditional on the compartment's `restore_epoch` and `change_seq`; the owner then reseals items in
further commits of up to 63 entries (item-objects.md section 7). Creating a vault is the same transaction plus the
`vaults` row, whose `vault_id` must equal the id inside the submitted root. A pending vault is invisible to `listVaultsV1`
unless the owner asks for it, is purged after its expiry, and becomes active through `activateVaultV1`.

### 7.5 Deletion

* Deleting a compartment writes a tombstone version of its header; its items become unavailable and are removed by the
  purge job. A secret is removed by writing a tombstone event, and the latest version of every item is never pruned.
* Deleting a vault sets `deleted`, hides it from everyone and sets `purge_after` (30 days). The owner can restore until then.
  A purge job hard-deletes the versions, objects and the vault row in batches. Relationships and the service audit trail
  are retained.
* Pruning hard-deletes versions below `beforeVersion` (never the latest, never one younger than the retention floor) and
  decrements the quota in the same transaction.

### 7.6 Concurrency, size and cost

Writes hold the compartment row lock and one object row lock for a few milliseconds: verification is dominated by one
ML-DSA-65 verification (well under a millisecond) and SHA-256 over at most 2 MiB. Writes to **different items of one
compartment serialise briefly on the compartment row but never fail**; writes to different compartments do not contend.
Large bodies are read before the transaction opens, so a slow client cannot hold a lock.

## 8. Behaviour worth stating

### 8.1 Collaborators see little

A collaborator can list and read only the latest version of the header and items of their own compartments, never the
root, other compartments, or the accounts of other collaborators. They may read the **versions of items** written after
their relationship began, without author identifiers (item-objects.md section 8). Responses to them carry no author
identifiers.

### 8.2 Attribution

Each version stores the submitting account. `listObjectVersionsV1` returns it to the owner, who can join it with the key
name in the signed item event (IG-12, format.md P-15). Neither is proof of a person.

### 8.3 Import and staged upload

An owner uploads a v3 vault through `createVaultV1` with `pending: true`, adds headers and items through `commitV1` or
`putObjectV1`, verifies locally, then calls `activateVaultV1`. Import always builds a fresh header and `seq 1` items
(item-objects.md section 10), in commits of at most 64 entries. A failed upload leaves a pending vault that expires and
is invisible (format.md P-13). The service cannot read the manifest, so it cannot check completeness; the owner client
does.

### 8.4 Restoring an old version

Done by the client: read the old version (an owner, or a collaborator within the version-read limit), decrypt it, and
write it as a **new** item event with the next `seq` through `putObjectV1`. The service's `seq` and `prev` check is
satisfied because the restored content is a new version, not a rewind.

### 8.5 Owner-key replacement (D-23)

The steps below are the target protocol. The current implementation instead rejects newly appended replacements
with 503 `owner_replacement_unavailable`; it neither holds nor applies the request. This temporary gate is not a
substitute for root authentication or the complete protocol.

The service cannot verify the replacement proof, which needs `S` (F-7). Left alone, an attacker holding only the owner's
**session** could submit a root with a forged replacement, bump the epoch, and lock the real owner out of service writes.

1. A root `putObjectV1` or `commitV1` whose new events include `owner_replaced` is **not applied**. The service stores the
   whole request in `vaults.pending_owner_replacement` and returns **202** with `pendingUntil` and `pendingSha256`. The
   current objects keep being served unchanged.
2. The owner and every collaborator are notified out of band (TASK-052, TASK-061 provide the mechanism), and object
   responses carry `Foreversafe-Owner-Replacement-Pending` so clients warn on the next read or write.
3. **Cancel.** `cancelOwnerReplacementV1` takes `pendingSha256` and a signature by the **current** owner key over
   `enc("foreversafe/v3/cancel-replacement", vault_id, pending_sha256)`, context `foreversafe/v3/cancel`. The service
   verifies it with the public owner key it holds. The signature, not the session, authorises it, so a session-only
   attacker cannot defeat the real owner.
4. If not cancelled by `pendingUntil` (24 hours), the service re-checks every entry's expected version and applies the whole
   request atomically. If any version moved meanwhile, the held request is dropped and the owner is told to redo it.
5. A genuine recovery, where the old key is lost, therefore takes a day by design.
6. Only one replacement may be pending. A second is 409 `replacement_pending`.

This is a service-level safeguard. Clients still require collaborators to confirm the new owner key by check code
(format.md 13.3), and an owner who holds `S` can verify the proof locally.

## 9. Error codes

| Code | Status | Meaning |
|---|---|---|
| `invalid_request` | 400 | Malformed request, header, path or query |
| `unauthenticated` | 401 | No valid session, or the account is not active |
| `step_up_required` | 401 | Recent authentication needed |
| `csrf_invalid` | 403 | Cookie session without a valid `Csrf-Token` |
| `forbidden` | 403 | Relationship exists but not the permission |
| `vault_suspended` | 403 | An administrator suspended the vault |
| `not_found` | 404 | No such object, or no relationship to it |
| `version_conflict` | 409 | Stale `If-Match`, or the object already exists; carries `currentVersion`. Also a rotation commit whose `expectedChangeSeq` or `expectedEpoch` moved |
| `stale_policy` | 409 | An item write at a generation other than the header's; carries `currentGeneration` |
| `epoch_changed` | 409 | The service was restored since the client's `epoch`; carries `currentEpoch` |
| `retention_floor` | 409 | A prune would delete a latest version or one inside the retention floor |
| `limit_reached` | 409 | A count limit was reached |
| `replacement_pending` | 409 | An owner replacement is already pending |
| `rotation_overdue` | 423 | A removed collaborator's compartment is past the rotation grace |
| `restore_fence` | 423 | A compartment restored from a backup older than its audited policy state is fenced until the owner repairs it |
| `precondition_required` | 428 | `If-Match` or `If-None-Match` missing |
| `too_large` | 413 | A size limit was exceeded |
| `quota_exceeded` | 413 | The owner's storage quota was exceeded |
| `invalid_object`, `unsupported_version`, `vault_id_mismatch` | 422 | Body fails strict validation |
| `chain_not_extension`, `chain_too_long` | 422 | An item's `seq` or `prev` is wrong, a root or header chain rewrites history, or a header chain is too long |
| `unauthorised_signer`, `owner_epoch_stale` | 422 | Signature authority |
| `slot_set_mismatch`, `body_hash_mismatch` | 422 | Public-field consistency |
| `use_tombstone`, `use_commit`, `precondition_missing`, `invalid_transition` | 422 | `DELETE` of an item (write a tombstone); a generation-raising header outside `commitV1`; a rotation commit without both preconditions; an item kind that is not a valid transition |
| `idempotency_mismatch` | 422 | Same key, different request |
| `rate_limited` | 429 | `Retry-After` is set |
| `internal_error` | 500 | Carries only `traceId` |
| `owner_replacement_unavailable` | 503 | The held replacement protocol is not implemented; no new replacement is applied |
| `unavailable` | 503 | Service, store or authorization data unavailable; never allow |

## 10. Capacity and history growth

Because history is kept until the owner prunes, storage grows with every edit. Under the per-item design a version is one
signed item event (about 10 KiB for a small secret) instead of a whole compartment. An illustrative estimate, not a
measurement; the per-record column is what the earlier design would have cost:

| Pattern (per user) | Per day, per item | Per day, per record (earlier design) | Per year, per item | Days until a 5 GiB quota, per item |
|---|---|---|---|---|
| Light: 20 edits a day, 40 KiB compartment | 0.2 MiB | 0.8 MiB | 0.07 GiB | more than 25,000 |
| Heavy: 100 edits a day, 200 KiB compartment | 1 MiB | 20 MiB | 0.4 GiB | about 5,000 |

For 100 users the light pattern is about 7 GiB a year in total and the heavy pattern about 40 GiB. Larger values cost more
per edit (a 1 MiB document is about 1.4 MiB per version), and the storage of **many small secrets** is higher than
before: about 10 KiB each at rest against a few hundred bytes inside a record (item-objects.md 9.2). The owner sees usage
in `getVaultV1` and `getLimitsV1`, the client warns at 80% of quota, and pruning frees space (never the latest version
and never inside the 30 day floor). Operators should alert on total database size and the largest owners (TASK-061). If
heavy use is expected, the choices are a larger quota, an opt-in retention policy per vault, or moving bodies to an object
store; none changes this API.

## 11. Backup, restore and availability

### 11.1 Design

Synchronous standby in a second zone; WAL archived continuously (archive timeout 60 s) to storage in a separate account;
base backups daily; point-in-time recovery retained for 35 days (*assumption*). Because deleted and pruned ciphertext remains
in backups until they expire, deletion cannot mean immediate erasure (HT-43); the user guide must say so.

### 11.2 What a restore changes

A restore to a point in time loses writes after that point, including **relationship changes**. A lost removal would silently
restore a former collaborator's service access. Therefore:

1. The service writes relationship, account-state, owner-replacement and **per-compartment policy** events to the separate
   append-only audit stream (HT-7, TASK-061) as well as the database, under a **fail-closed commit protocol** with a
   durable transaction id: (a) append an `intent` record carrying the id and wait for its durable acknowledgement; (b)
   commit the database transaction, storing the id with the change; (c) append a `commit` record, and only then answer
   the caller. If (a) cannot be acknowledged the operation fails with 503 and nothing is committed. If (c) cannot be
   appended the caller gets 503 (a retry with the same `Idempotency-Key` returns the stored result), and the `intent`
   stays **unresolved**. After a crash or a restore every unresolved `intent` is resolved **conservatively**: a removal
   is treated as applied, and an unresolved policy intent **fences** its compartment (`restore_fence`) until an
   owner-confirmed repair, because the stream cannot say whether the database commit happened. So no acknowledged change
   can be missing from the stream.
2. After any restore the service starts **read-only**, replays relationship and state changes from that stream newer than
   the restore point, and only then accepts writes. If the stream cannot be shown to be complete up to the restore point,
   the service stays read-only.
3. Clients that hold a newer head than the restored service report `rollback` (sync.md 9). If the client's cached verified
   event strictly extends what the service now serves for an item, the client may offer to **re-publish** it with
   `If-Match` on the current version; the service's `seq` and `prev` check passes because the served event is an
   ancestor. A malicious restore is indistinguishable from this and the user is told so.
4. **Restore epoch.** The epoch is allocated from the **audit stream**, which survives the restore: the procedure appends a
   `restore` record and takes the next value from it, then writes that value into `service_state.restore_epoch`. Restoring
   the same backup twice therefore yields two different epochs. Clients compare it for inequality: a client that presents a
   different epoch to the change feed or a rotation commit gets 409 `epoch_changed`, discards its cursor and relists,
   because a restore can move `change_seq` backwards and reuse values.
5. **Policy fence.** The audit stream records, per compartment, the highest `policy_generation` committed and the hash
   of each header. After the replay, any compartment whose restored header is at a lower generation than the audited one
   is **fenced**: item writes get 423 `restore_fence`. The fence is cleared only by an **owner-confirmed repair**. The
   owner reads the ordered audit evidence through `listCompartmentAuditV1` (policy commits, header hashes, relationship
   additions and removals with the account's display name) and the repair commit carries `reviewedAuditSeq`, the last
   audit entry the owner reviewed. The service clears the fence only if the new header's generation is above the
   audited one **and** `reviewedAuditSeq` covers every relationship removal recorded for the compartment, so a removal
   made after an audited header cannot be skipped. The service cannot map accounts to key slots, so the owner client shows
   the removals beside the slot list and requires an explicit keep or revoke for every slot; a rotation never wraps the new
   DEK to a slot the owner has not confirmed. The repair is either a republished header that matches the audited
   generation and hash, followed by any further revocations, or a fresh rotation from the restored header. This stops the
   remaining users writing new ciphertext under a DEK that a removed holder knows.
6. TASK-062 exercises all of it against the RPO and RTO.

The implementation exposes `BeginRestore`/`CompleteRestore` operations and keeps PostgreSQL in `read_only` mode until
audit continuity is checked. Writes receive `503 restore_read_only`; `/live` remains available while `/ready` reports
`DOWN`. This mechanism is independently deployable from the later infrastructure measurements.

TASK-062 operational recovery exercise:

- Record the database and audit-stream backup watermark, start time, service state and any test relationship or policy
  change before the restore.
- Restore the database and audit stream into an isolated environment. Do not copy private keys or plaintext test fixtures
  into the operator environment.
- Confirm the restored service cannot accept writes until restore epoch and compartment audit replay complete. The
  restore must advance the global epoch, reset the compartment change cursor, add a `restore` audit entry and fence the
  compartment.
- Replay relationship, account-state, owner-replacement and compartment-policy audit entries. Remove stale relationships
  conservatively and require owner-confirmed repair for unresolved policy intents.
- Relist with the new epoch, verify an older client cursor returns `409 epoch_changed`, and verify a cached client head
  that strictly extends the restored ancestor can re-publish under the current version.
- Retain timestamps and raw, redacted results for standby failover and point-in-time restore duration. Compare standby
  failover with the 99.95% availability target and point-in-time restore with the 1 hour RTO; storage size and actual
  backup infrastructure determine whether the measured RTO is achievable.
- Repeat the exercise for a second restore of the same backup and require a different restore epoch. The exercise does
  not claim to recover lost device keys, and it does not make backups a freshness anchor.

### 11.3 Availability measures

Two or more API instances behind a load balancer; `/healthz` (process) and `/readyz` (database and relationship store);
graceful shutdown; migrations expand then contract; no endpoint depends on an external service that can fail open
(authorization failures return 503).

## 12. Service-safe code and the contract tests

### 12.1 The import boundary

The hosted service verifies signatures but must not be able to decrypt. `internal/crypto` mixes both: the length-prefixed
encoding helpers (`Enc`, `Dec`, `U32`, `U64`, `I64`), the base64url `Bytes` type, the fingerprint helpers and the
fixed-size constants sit beside HPKE, ML-KEM, Argon2id and AEAD code, and `internal/vault` mixes record types with
decryption. The design splits out two leaf packages (built by TASK-068, no behaviour change):

| Package | Holds | May import |
|---|---|---|
| `internal/enc` | `Enc`, `Dec`, `U32`, `U64`, `I64`, `Bytes` (JSON base64url), the size constants | the standard library, `internal/strictjson` |
| `internal/recordchain` | header and root envelope types, item event types, strict parsing, event messages and hashes, signature verification, slot folding, owner epochs, checkpoints, cutover lists, heads and ancestry checks | `bytes`, `crypto/mldsa`, `crypto/sha256`, `encoding/binary`, `encoding/hex`, `encoding/json`, `errors`, `fmt`, `slices`, `strings`, `internal/enc`, `internal/strictjson` |

`internal/crypto` and `internal/vault` then import these and re-export the old names so callers do not change. The hosted
service imports only `internal/recordchain` and `internal/enc` from this repository. A test on the service's full
dependency graph (like the existing one for the static server, which stays as is) forbids `crypto/hpke`, `crypto/mlkem`,
`crypto/hkdf`, `golang.org/x/crypto`, `internal/crypto`, `internal/vault`, `internal/app`, `internal/shamir` and
`internal/storage`.

The verifier's test checks the direct-import allowlist above and the resolved production dependency graph, including
transitive imports, for the current host, Linux/macOS/Windows on amd64 and arm64, and js/wasm under the active build
tags. Other target or optional-tag combinations require their own checks. Standard-library implementation dependencies
are allowed except for the forbidden packages; non-standard dependencies must be one of the three leaf packages.
The shared verifier accepts an optional trusted owner-proof checker rather than a secret. Client code can supply one
using `internal/crypto`; hosted code must leave it unset, so replacement events remain explicitly unproven.

### 12.2 What is already enforced

[api/contract_test.go](../api/contract_test.go) reads the contract and fails if: an operation lacks an id, a 401, a 429
or a 503; a state-changing operation lacks `Idempotency-Key` or the CSRF parameter (the read-only account lookup is the one
exemption); any property or parameter name looks like a secret (`passphrase`, `password`, `secret`, `privateKey`,
`keyFile`, `seed`, `plaintext`, `dek`, `credential`); or an object body uses a JSON-suffixed media type. Each guard was
mutation-checked to fail when its rule is broken.

### 12.3 To be added with the implementation

Contract conformance tests that run the generated server against this specification (TASK-054), a canary-secret end to end
test that searches all traffic, storage and logs (TASK-063), and the dependency-graph test above (TASK-054).

## 13. Scenario review

Expected results; TASK-052 to TASK-054 and TASK-061 turn them into tests.

| ID | Scenario | Expected |
|---|---|---|
| R-1 | A collaborator reads `root`, or `getVaultV1`, or commits | 404 |
| R-2 | An account with no relationship reads any object; a collaborator reads another compartment's header or item | 404 in both cases |
| R-3 | A collaborator writes a header, deletes a compartment, prunes, reads versions older than their relationship, or manages collaborators | 403 (404 for versions that predate the relationship) |
| R-4 | `putObjectV1` without `If-Match` or `If-None-Match` | 428 |
| R-5 | A stale `If-Match` | 409 with `currentVersion`, no body, nothing stored |
| R-6 | The same `Idempotency-Key` and body twice | One new version; the second call returns the first result |
| R-7 | The same key with a different body | 422 `idempotency_mismatch`, nothing stored |
| R-8 | A collaborator writes an item signed by a key that is not an active slot | 422 `unauthorised_signer` |
| R-9 | A collaborator writes a header, or adds a slot with no owner-signed enrolment event | 403; 422 `slot_set_mismatch` |
| R-10 | A collaborator writes an item whose `seq` is not stored plus one, or whose `prev` is not the stored event hash, with the right `If-Match` | 422 `chain_not_extension` |
| R-11 | An item whose `SHA-256(nonce \|\| ciphertext)` does not match the submitted body, or whose nonce was replaced | 422 `body_hash_mismatch` |
| R-12 | An item body of 3 MiB plus one byte; a header policy chain of 257 events; the 10,001st item | 413 `too_large`; 422 `chain_too_long`; 409 `limit_reached` |
| R-13 | A commit with one stale entry among several | 409, no entry applied, no version created |
| R-14 | A commit fails on the last entry (injected) | Rollback; objects, quota and idempotency unchanged |
| R-15 | A write races the owner removing that collaborator | Strict order by lock: whichever commits first decides; never a write after the removal commits |
| R-16 | After a removal, another collaborator writes within the grace; then after it | `Foreversafe-Rotation-Pending: true`; then 423 `rotation_overdue`; the owner's rotation commit clears it |
| R-17 | A write would exceed the quota | 413 `quota_exceeded`, nothing stored; after a prune it succeeds |
| R-18 | `beforeVersion` greater than the current version | 400; the latest version is never deleted |
| R-19 | Delete a vault, restore within 30 days, then after purge | 204, 204, then 404 |
| R-20 | A pending vault is listed by another device, then expires | Hidden unless `includePending` by the owner; purged after 72 hours |
| R-21 | The relationship store is unavailable | 503 on every authorised operation, never allow |
| R-22 | A step-up operation with an old session | 401 `step_up_required` with `max_age`; succeeds after re-authentication |
| R-23 | A cookie session without `Csrf-Token` on a write | 403 `csrf_invalid` |
| R-24 | The eleventh account lookup in a minute | 429 with `Retry-After` |
| R-25 | A root write contains `owner_replaced` | 202 with `pendingUntil`; objects unchanged; owner and collaborators notified; warning header present |
| R-26 | The pending replacement is cancelled with a valid signature from the current owner key, then with a bad signature, then by a session only | 204; 422; the session alone cannot cancel (the request needs the signature) |
| R-27 | The delay passes with a moved version | The held request is dropped, the owner told; no partial application |
| R-28 | A second `owner_replaced` while one is pending | 409 `replacement_pending` |
| R-29 | A collaborator reads an object response | No author identifiers or other collaborators appear anywhere in it |
| R-30 | Restore from a backup, then replay the audit stream | A removal made after the restore point is reapplied before writes resume |
| R-31 | A client holds a newer item event than the restored service | Reports rollback; offers re-publish; the service accepts it when it extends the served event |
| R-32 | Two collaborators write different items of one compartment at once | Both succeed; neither gets 409 |
| R-33 | Two collaborators write the same item from the same version | The second gets 409 `version_conflict` with `currentVersion`, no body, nothing stored |
| R-34 | An item write at generation `g` after the header committed `g+1`, including one that waited on the compartment lock behind the rotation | 409 `stale_policy` with `currentGeneration`; never stored at `g` |
| R-35 | A rotation commit with an `expectedChangeSeq` that an item write has since advanced, or an `expectedEpoch` that a restore changed | 409; nothing stored |
| R-36 | `listCompartmentChangesV1` with `after=0`, then with the returned cursor after more writes, under concurrent writers | Every item appears once with its latest version; no committed change is skipped |
| R-37 | `listCompartmentChangesV1` with an `epoch` older than `restore_epoch` | 409 `epoch_changed` with `currentEpoch` |
| R-38 | A collaborator `DELETE`s an item; a prune targets a latest version or one inside the retention floor | 422 `use_tombstone`; 409 `retention_floor` |
| R-39 | A compartment restored to a lower generation than the audit stream records | Item writes get 423 `restore_fence` until an owner-confirmed repair |
| R-40 | A relationship removal while the audit stream is unavailable | 503; the removal is neither committed nor acknowledged |
| R-41 | The same backup is restored twice | The two restores have different `restore_epoch` values, both taken from the audit stream |

## 14. Compliance notes (nothing required yet)

Recorded so they are not rediscovered; none is a requirement today.

* **Data residency.** One region, one database. Backups and the audit stream must stay in the chosen region if a rule
  appears.
* **Personal data held by the service.** Email or handle, display name, authentication metadata, IP addresses,
  relationships and activity times. Vault content and key names are not held. Erasure of an account conflicts with the
  retained audit trail and with backups; a retention and erasure policy is needed before a privacy review.
* **Audit retention.** The service audit log has no required period. Assumed one year until stated (TASK-061).
* **Frameworks (for example ISO 27001, SOC 2).** The design already produces evidence for access control, change control,
  logging, encryption in transit and backup; encryption at rest of the database volume is an additional operator control
  and is not a substitute for client-side encryption.
* **Not claimed.** No certification, audit or "zero-knowledge" claim (RG-5).

## 15. Out of scope for the first release

A witness endpoint for head attestations (sync.md 9.4, reserved `/api/v1/vaults/{v}/objects/{o}/attestations`);
read-only collaborators (TASK-066); ownership transfer; object-store tiering; per-vault retention policies; webhooks.
