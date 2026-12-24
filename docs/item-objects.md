# Per-item objects: design spike

**Status: decided in principle 2026-12-18 and applied by TASK-080; nothing here is implemented.** The owner
approved D-24 to D-29 as written and amended D-30 (section 13). The normative encodings are in
[format.md section 15](format.md#15-per-item-objects-normative-phase-3-design); this document is the rationale, cost and
acceptance cases (PI-1 to PI-52). [format.md](format.md), [sync.md](sync.md), [hosted-api.md](hosted-api.md), the
OpenAPI contract and the threat model carry the amendments, each marked where it supersedes earlier text.

## 1. Question

Hosted storage today writes one object per private compartment ([format.md 12.4](format.md#124-object-model)). Every
edit uploads the whole compartment and every two writers of one compartment collide. Can the unit of storage and
concurrency be the **secret** instead, with the compartment remaining the unit of keys and authorisation?

**Answer: yes.** The key hierarchy, recipient slots, owner policy statement, owner epochs, enrolment and relationship
authorisation are unchanged. What changes is what an object is, how a write is verified, and how conflicts resolve.

## 2. What is kept and what moves

| Concern | Today (format 12) | Proposed |
|---|---|---|
| Key unit | Compartment DEK, slots, owner wrap | Unchanged |
| Authorisation unit | Relationship to the compartment | Unchanged. An item inherits its compartment's relationships |
| Storage and write unit | `record.<c>`: all items sealed together | `compartment.<c>` header (no items) plus one `item.<c>.<i>` object per secret |
| Version counter | Service `version`, separate from the chain `seq` (C-4) | **One counter**: the item's `seq` is its service `version` |
| History | A chain of events inside each record, up to 256 events, owner compaction | Each item object holds only its **latest signed event**. Earlier events are earlier service versions |
| Who writes the compartment object | Owner and collaborators | The **header is owner-only**. Collaborators write items |
| Conflict | 409, replay operations, conflict copy | 409, fetch, **rebase and write the next version** (section 5) |
| Local file | Root plus private records | Same file, items embedded (section 10) |

Open compartments stay in the root, sealed under `S`, owner-only. They are out of scope (section 14).

## 3. Objects

| Object | Id (API path form) | Holds | Written by |
|---|---|---|---|
| Root | `root` | Unchanged, except the manifest lists compartments only, not items | Owner |
| Compartment header | `compartment.<c>` | `compartment_id`, `policy_generation`, slots, retired slots, owner wrap, **DEK ladder** (section 7), the sealed `policy` statement, the sealed compartment name and description, and an owner-only **policy chain** | Owner |
| Item | `item.<c>.<i>`, `i` a random 128-bit id | The latest **item event** (section 4) | Owner or a collaborator with a slot |

The header is the old record with the items taken out. The policy chain keeps the owner-signed events
(`private_record_created`, `private_recipient_enrolled`, `private_recipient_revoked`, `private_compartment_renamed`,
`rekey_started`). Recipient signers no longer appear in it, so collaborators never write the header. The slot fold of
TASK-073 is reused unchanged: it is now the authority that item events are checked against.

## 4. The item event

```
event = { item_id, seq, time, prev, policy_generation, owner_epoch, base_seq, kind, op_ids,
          nonce, ciphertext, signer_fingerprint, signature }
kind  = put | tombstone | rekey
signed bytes = enc("foreversafe/v3/item-event", vault_id, compartment_id, item_id, u64(seq), i64(time), prev,
                   u32(policy_generation), u32(owner_epoch), u64(base_seq), kind, enc(op_ids...),
                   body_sha256, signer_fingerprint)
signature    = ML-DSA-65, context "foreversafe/v3/audit"
event_hash   = SHA-256(enc(signed bytes, signature))
```

- `seq` starts at 1 with `prev` all zero. Each write is `seq + 1` with `prev` equal to the previous `event_hash`.
  The event type is signed, which closes the gap recorded against TASK-067 (private-event messages omit the type).
- `base_seq` is the version the author's change was **based on**. It is what marks an overwrite (section 5).
- `op_ids` are the client operation ids folded into this write (up to 32, 16 bytes each; sync.md 4.2 and format.md 14.1
  use one). They let a client recognise its own applied operations.
- The nonce is covered by the signature through the signed field `body_sha256 = SHA-256(nonce || ciphertext)`, so a relay
  cannot swap it, and the service can check the field against the body without decrypting.
- `kind = tombstone` has an empty nonce and ciphertext and is verified by signature and chain position alone; there is
  nothing to decrypt. At a rotation a tombstone is **carried forward by an owner-signed `rekey` with an empty body**, so
  no item of any kind stays below the current generation (section 7). `kind = rekey` with a body reseals the unchanged
  plaintext of a live item under a newer DEK. A `rekey` is valid only after the matching predecessor: an empty one
  after a tombstone (or an empty `rekey`), one with a body after a `put` (or a body `rekey`); the service and clients
  enforce this, so a faulty owner-signed `rekey` cannot delete a live item or revive a deleted one.
- **Generation never decreases along an item's chain.** An event whose generation is below its predecessor's is invalid.
- **Ciphertext:** XChaCha20-Poly1305 under the DEK of `policy_generation`, fresh 24-byte nonce,
  `AAD = enc("foreversafe/v3/item", vault_id, compartment_id, item_id, u64(seq), u32(policy_generation))`.
  Binding `seq` stops a valid ciphertext being replayed as another version. The plaintext is strict JSON
  (`name`, `kind`, `mime`, `value`, `created`, `modified`) padded to a multiple of 4 KiB (format.md section 5), at most
  2 MiB of ciphertext.

**Verification of a fetched item** (a client, and the public parts at the service):

1. Parse strictly; check limits; check `item_id` and compartment match the object id; check that `body_sha256` equals
   `SHA-256(nonce || ciphertext)` of the body supplied, before anything else is trusted.
2. The compartment header verifies (format.md 12.5 steps 1 to 4) and its policy chain head is compared with the **saved
   header head** (a replayed older header is a rollback); `policy_generation` is not above the header's.
3. The signer was active at `policy_generation` (the slot fold) or is the owner key of `owner_epoch`; `rekey` needs the
   owner and a matching predecessor. Verify the signature. A collaborator event's epoch is informational and not above
   the current one. An owner-signed event obeys the epoch rules of format.md 13.3 **when it is a new head**: an event
   already verified and stored is never re-judged by the epoch rule (so an unchanged item signed by a previous owner
   epoch stays valid), but a new head signed by an owner key of an older epoch is accepted only if a retained cutover
   entry lists it or it is an ancestor of a listed entry. Replacing the owner key therefore needs a cutover for every
   compartment, which the full rotation after a compromise (enrolment.md) already performs; without one such items are
   `unverified` until acknowledged.
4. **Generation cutover.** If the header's generation `G` is above the event's generation `g`, the event is valid only
   if a retained **cutover list** of the rotation out of `g` (section 7) contains its `(item_id, seq, event_hash)`, or
   it is an **ancestor, proved by the `prev` links, of a listed entry or of an owner-signed `rekey` valid at the current
   generation**. Only the owner vouches for history this way: an ancestor of a collaborator's current-generation event
   does not count, so an active collaborator cannot launder an event signed by a removed key. A *new* event at an older
   generation that is none of these is refused. This is what stops a removed holder, with a service's help, from
   extending an item at the old generation after revocation, and it lets an offline client verify a multi-version jump
   across a rotation, including after the cutover list has been dropped.
5. Against the locally stored head `{seq, hash}`: `seq == head.seq` with a different hash is a **fork**;
   `seq < head.seq` is a **rollback**; `seq == head.seq + 1` with `prev == head.hash` **extends**. A larger jump is
   **never accepted on signatures alone**: the client fetches the intermediate versions (section 8) and verifies
   every link back to its head. If they are unavailable (pruned, section 8) the item is stored as `unverified jump`:
   shown, marked, and the head advances only when the user acknowledges it or a cutover list covers it. A checkpoint is
   an owner assertion; a collaborator signature is not.
6. Decrypt a body with the DEK for the event's generation and check the AAD; tombstones and empty `rekey` events have
   nothing to decrypt. Persist the new head before showing it. The normative text is format.md 15.4.

### 4.1 What the service checks on an item write

After authorisation and in the same transaction as the write (hosted-api.md 7.2), using only public fields (D-16).
**Lock order:** the relationship row, then the **compartment row** `FOR UPDATE`, then the object row, then the quota
row. The header's generation and slots are read **after** the compartment lock is held. Rotation (section 7) takes the
same lock, so an item write is ordered either wholly before or wholly after a rotation, never across it.

1. The body parses as an item event within size limits; ids match the object id.
2. `seq == stored.seq + 1` and `prev == stored.event_hash`; a create is `If-None-Match: *` with `seq == 1`. The
   `If-Match` version equals `stored.seq`. Otherwise 409 with `currentVersion` and no body.
3. `policy_generation` equals the header's current generation, else 409 `stale_policy` with `currentGeneration` (a
   different problem code from a version conflict, which carries `currentVersion`). This stops a removed key writing at
   any generation after its removal; the client procedure is in section 5.1.
4. The signer fingerprint is in the active slot set of the header (or is the owner key of the current epoch);
   `rekey` and owner-only kinds need the owner. The signature verifies.
5. The event's `body_sha256` field equals `SHA-256(nonce || ciphertext)` of the submitted body; tombstones and empty
   `rekey` events carry no body.

There is no chain-prefix check, because the object does not carry a chain. A malicious collaborator therefore cannot
rewrite item history, because the service accepts only the next version. A malicious service is caught by client heads,
as today.

### 4.2 The change feed

Tracking changes is one new read: `GET /vaults/{v}/compartments/{c}/changes?after=<cursor>&limit=`. It returns metadata
only: `{objectId, version, eventHash, size, changeSeq, kind}` ordered by `changeSeq`.

- `changeSeq` is a per-compartment counter incremented **under the compartment row lock inside the write transaction**.
  A global sequence is not used: sequence values can commit out of order, and a reader holding a cursor would then miss
  rows. The lock serialises commits within one compartment for a few milliseconds; it does not make writers fail. Two
  different items never produce a 409.
- **A restore epoch guards the cursor.** A database restore can move `changeSeq` backwards, which would hide new changes
  behind an old cursor and reuse sequence values. The service keeps a durable `restoreEpoch`, incremented at every
  restore. The feed returns it, and requests and the rotation precondition carry it (`epoch`, `expectedEpoch`). A
  client whose epoch differs gets 409 `epoch_changed`, discards its cursor, and reconciles from `after=0` against its
  heads, so a rolled-back service is also reported as rollback.
- A client syncs by reading the feed from its cursor, comparing `eventHash` with its heads, and fetching only changed
  items. A new device reads the whole feed. `after=0` returns one entry per item (its latest version), so it is also the
  complete item list.
- **The cursor is crash-safe.** A client stores a cursor in the same local transaction as the heads and bases of every
  change up to it. It advances only over a contiguous prefix whose items were all fetched and **stored**, each with its
  verification state (`verified`, `unverified jump`, `verification failed`). A failed fetch or a crash stops
  advancement. An entry whose ancestry cannot be proved because intermediate versions were pruned does not block the
  cursor: the item is stored as `unverified jump` and waits for acknowledgement. Latest versions are never pruned, so
  the entry itself can always be fetched.
- **The feed is an optimisation, not proof of completeness.** A service can omit a change and return an empty feed. At
  the start of each session a client therefore also reads the **whole** item metadata list of each open compartment
  (about 100 bytes per item) and compares it with its heads: a missing item, a lower `seq` or a different hash at an
  equal `seq` is `unavailable`, `rollback` or `fork` (section 6).

## 5. Concurrency: last write wins, with a visible marker

B edits item 1 expecting version 3. A has already written version 4.

1. B's client writes `seq 4`, `prev = h3`. The service answers 409 `currentVersion: 4`.
2. B's client fetches version 4 and verifies it (section 4). It decrypts it with the DEK.
3. B's client **replays its operation on the current plaintext** and writes `seq 5`, `prev = h4`, `If-Match: 4`,
   with `base_seq = 3`. It stays 3. It is not raised to 4.
4. On success B's value is version 5. On another 409 it repeats from step 2, at most five times with jitter, then the
   operation stays queued as `contended`.

`base_seq < seq - 1` is the author's **claim** that they wrote without having seen the intervening versions. It is
signed, so it is attributable, but a buggy or hostile client can misstate it. The protection for A therefore does not
depend on it (below); `base_seq` only labels the change as a blind overwrite rather than an informed edit.

| Who | What they see |
|---|---|
| B | A notice: "Replaced version 4 by `alice-laptop`." with **Compare** and **Restore version 4**. B's client holds version 4 because it fetched it |
| A | On the next sync A's client examines **every version after its own head**, not only the latest. A version counts as external when it did not originate from this device's own operations, decided by the durable `op_ids` it recorded and **not** by comparing signer keys, so a second device sharing the same key (an owner on two devices) is flagged too. Each external version that changes a field A last set puts the item in **Needs attention** as "changed by `bob-laptop`", listing the fields (from comparing the two plaintexts) and, where `base_seq` says so, "without seeing your version". A's own version 4 is in the local `bases` store. A acknowledges it to clear it. A later write by C does not hide B's |
| Deleting author | A tombstone has no plaintext, so a **tombstone to live** transition is detected explicitly: the client that wrote the tombstone (by `op_id`) is told "restored by `bob-laptop`" whatever the fields are |
| Owner | The same through the audit view. The service keeps every version until pruned (section 8) |
| Anyone else | A later writer who saw version 5 writes `base_seq = 5`, which is a normal edit and raises no flag |

Reconciliation between A and B is out of band, as you described. The system guarantees that the overwritten value is
**recoverable and visible**, not that it is merged.

### 5.1 Making a retry safe, and recovering from `stale_policy`

- **Prepared requests are durable.** Before sending a write, a client stores the exact request bytes and its
  `Idempotency-Key` in the sealed pending queue. After a crash or timeout it **resends those bytes**. It never rebuilds
  the event, because a new nonce and signature would be a different body under the same key
  (`idempotency_mismatch`). A new request is built only after a 409.
- **After the idempotency window** a retry gets 409. The client walks the item's versions back to its `base_seq` and
  looks for its `op_ids` (S-6). If a needed version has been pruned the client **does not guess**: the operation stays
  queued as `Needs attention` and nothing is reapplied.
- **On `stale_policy`** the client fetches and verifies the **header**, not only the item. If its key is still active it
  unwraps the new DEK, replays its operation on the current plaintext as an event at the new generation, and retries. If
  its key is gone the operation is orphaned and exported, not sent (sync.md section 7).

**Operation-based rebase.** A queued operation is a field change (`set name`, `set value`, `set kind`, `set mime`) or a
tombstone, as in sync.md 3.2, not a snapshot of the item. So A changing the value while B renames the item leaves both
changes. Only two changes to the **same field** are last-write-wins.

| B's operation | Current item | Result |
|---|---|---|
| set field(s) | live, changed | Fields applied to the current plaintext; flagged overwrite for fields A also changed |
| set field(s) | tombstoned | Item **restored** with B's change applied to the last live plaintext. B's client uses its own local base if it has one (it edited from it); otherwise it reads the earlier version (section 8), which the service may deny if it predates B's relationship. With neither, the operation stays queued as `Needs attention` and nothing is guessed |
| remove | live, changed since B's base | Tombstone written; flagged. A is told |
| remove | already tombstoned | Nothing to do; the operation is marked applied |
| add | n/a | New `item_id`, `seq 1`; cannot conflict |

This reverses the 2026-12-17 decision that conflicts are never last-writer-wins and supersedes D-22 for items (D-25).
Principle 1 of sync.md becomes: a change is never **silently** lost. It is applied, or it is kept as recoverable
history and flagged to the person whose value was replaced.

**Offline.** A queue flushed after days applies the same way and may replace newer work. The flag and the history are
the protection, as above. The alternative, asking B to confirm when `base_seq` is far behind, is left to the client and
needs no format change (D-25).

## 6. Existence and withholding

Collaborators cannot sign an item-set manifest, and an owner-signed one would bring contention back on every add.

- **Remove is a tombstone** (`kind = tombstone`, next `seq`). The latest version of an item is never pruned (section 8),
  so a tombstoned item keeps its object and counts toward the item ceiling of D-30 (tombstones included). Reclaiming old
  tombstones needs authenticated anti-resurrection state and is a follow-up, not part of this design.
- A client holding a head for an item that the service no longer serves reports it `unavailable` (P-11 behaviour). The
  full metadata list at session start (4.2) makes this a **continuing** check, not only a first-use one.
- A new device cannot tell what is missing from a service that omits items from the start. This is the existing
  first-use limit (D-6, D-21). The summary on a new device gains a **compartment digest**: `SHA-256` over the sorted
  `(item_id, seq, event_hash)` list. Devices comparing it at the same moment detect divergent views, which strengthens
  the optional head code of sync.md 9.3.
- **Every rotation is an authenticated checkpoint of what the owner saw.** The cutover list (section 7) is an
  owner-signed item set at a known moment, so after a rotation any device can detect a withheld or rolled-back item
  older than that cutover, on first use too. It attests what the **owner's client verified**, not that the service was
  honest: before signing, the owner client verifies every listed event (signature, ancestry to its own heads) and marks
  any item it has never seen as `not previously seen`. A malicious service that omitted an item from the very start,
  to an owner who never saw it, is not caught by this (the first-use limit, D-6).
- **Hook, not built (D-27):** the owner may also sign such a checkpoint on demand, without rotating.

## 7. Rotation and revocation

Revocation raises `policy_generation` and gives the compartment a new DEK (format.md 11.5). With per-item objects that
means resealing every item, and a commit takes at most 64 entries (hosted-api.md 5).

**The DEK ladder.** The header holds `ladder`: for each past generation `g`, `DEK_g` sealed under `DEK_{g+1}`. Every
remaining holder unwraps the current DEK from their slot and can derive all earlier ones. A removed holder keeps what
they already had and gets nothing newer.

**The cutover list.** In the same header, the owner signs `cutover[g] = [(item_id, seq, event_hash)]`: every item at the
moment of the rotation out of generation `g`, tombstones included. It is sealed in the header, 56 bytes per item (about
56 KiB per 1,000 items; the item ceiling of D-30 also bounds the header). Clients use it to decide which events at an
old generation are genuine (section 4, step 4). Without it a removed holder with a colluding service could sign a
successor to any item at the old generation after their removal, and a client could not tell that from a genuine write
it had not yet synced.

- **Retention.** The header keeps `cutover[g]` while **any item, live or tombstoned,** is still below generation
  `g + 1`; resealing carries tombstones forward as empty-body `rekey` events (format.md 15.2), so the commit that
  completes it may drop `cutover[g]`. After that an old event is still verifiable: it is an ancestor, by `prev` links, of
  the `rekey` that is valid at the current generation (format.md 15.4, step 4), which is how an offline client verifies a
  jump across a rotation (PI-29). A **new** device's view of the old generations rests on first-use trust and its
  acknowledgement (D-6). At most **four** cutover lists are retained, so the header stays bounded; a fifth rotation
  waits until earlier resealing completes.
- **Overlapping rotations are allowed**, within that bound. A second rotation may begin before the first finishes. Its
  cutover list
  covers every item with the generation it is at, the ladder grows by one entry, and "incomplete" counts **every live
  item below the current generation**, not only those at the previous one. Interrupted resealing batches simply
  resume, since each `rekey` is conditional on the item's version.

1. **Step 1, one commit** of the root and the header (two entries, so the manifest generation of format.md 12.4 stays
   consistent). The owner reads the item metadata list at restore epoch `E` and change sequence `N`, then commits the
   header at generation `g+1` with the new DEK, the slots of the remaining keys, the ladder entry, the cutover list and a
   signed `rekey_started`, **conditional on the compartment still being at `E` and `N`**. If a collaborator wrote in
   between, or a restore happened, the commit fails and the owner repeats. The commit takes the compartment lock (4.1),
   so the list is exact. From then on the service refuses writes at generation `g` (409 `stale_policy`).
2. **Step 2, in batches:** the owner reseals each item below the current generation as a `kind = rekey` event at the
   current generation, up to 63 per commit: a live item with its unchanged plaintext resealed under the new DEK, a
   tombstone as an empty-body `rekey` ("the tombstone, re-attested"). Until an item is resealed it stays readable by
   remaining holders through the ladder.
3. The compartment shows `rotation incomplete: N items` while any item remains below the current generation. This
   is what `rotation_pending` already means in D-14.

A collaborator write that races step 2 gets a 409 for that item, fetches the `rekey` event, decrypts it through the
ladder, and rebases (PI-12). An owner `rekey` does not raise the "changed by" flag **only when the client has verified
that the plaintext is unchanged** (it compares the `rekey` with its predecessor when it can read it); otherwise the
transition is shown as `unverified rekey` and treated as an ordinary change, so a faulty or hostile owner-signed `rekey`
cannot replace a value silently. Enrolment is unchanged: it adds a slot at the same generation and touches no item.

**Repair after a restore.** A restore fence (hosted-api.md 11.2) is cleared only by an **owner-confirmed** repair: either
the owner republishes a header whose generation and hash match the audited ones, or the owner rotates again from the
restored header **after reviewing its slot list** against the audited removals the service shows, removing any key that
should no longer hold access. A rotation never wraps the new DEK to a slot the owner has not confirmed.

**Residual, stated:** resealing does not protect ciphertext a removed holder already copied (HT-20), and **earlier
versions stay sealed under the old DEK** in storage and backups until they are pruned or expire, so a later leak of
stored data exposes them to a removed holder. Resealing protects the *current* values against such a leak and against a
service handing out current content under the old key. Prune and backup expiry reduce the exposure, subject to the
retention floor in section 8.

## 8. History

Each write is a new service version of the item object (hosted-api.md 7.1). The retained events form the item's
chain. Verifying a jump (4, step 5), finding one's own `op_id` after the idempotency window (5.1), restoring a tombstoned
item and the "changed by" check (5) all need earlier versions, so **collaborators may read the versions of items in
their compartments** (D-25). This adds read access that `listObjectVersionsV1` and `getObjectVersionV1` give only to
owners today.

- **Limited to versions written after the collaborator's relationship was created.** The service enforces this by
  access control, not by cryptography: a collaborator holds the whole DEK ladder, so a malicious service could still
  hand them older ciphertext. It does mean a newly enrolled collaborator cannot ordinarily read items that were deleted
  before they joined. This is the disclosure the owner accepts when adding someone; it is stated in the enrolment
  ceremony text (TASK-080).
- **Pruning stays owner-only and has a floor.** The service refuses to prune the latest version of an item, and any
  version younger than the retention floor (*assumption:* 30 days, well above the 7 day idempotency window). Beyond
  the floor, a client that needs a pruned version keeps its work and asks the user rather than guessing.

## 9. What the service learns, and what it costs

### 9.1 Leakage added to format.md 12.7

| New or sharper | Why |
|---|---|
| **Number of items** per compartment | Each item is an object |
| Size per item (4 KiB buckets) | Previously only the whole record's size |
| **Which key wrote which item, and when** | `signer_fingerprint` and time are public per item event; previously per compartment event |
| Edit frequency per item | A hot item is visible |

Names, kinds, MIME types, values and timestamps inside items stay hidden. Item ids are random. A compartment with few
items is no longer indistinguishable from one with many. This is accepted and must be written into the user guide and
threat model (D-28).

### 9.2 Size, with the arithmetic

An ML-DSA-65 signature is 3,309 bytes, 4.4 KiB as base64. An item event is about 10 KiB as JSON for a small secret
(signature, a 4 KiB padded ciphertext as base64, fields).

| | Per-compartment record | Per-item object |
|---|---|---|
| One edit uploaded | Whole compartment (40 KiB light, 200 KiB heavy, hosted-api.md 10) | About 10 KiB, or more for a large value |
| Storage per edit kept in history | Same | About 10 KiB |
| 20 edits a day, light pattern | 0.8 MiB a day | about 0.2 MiB a day |
| 100 edits a day, heavy pattern | 20 MiB a day, about 250 days to a 5 GiB quota | about 1 MiB a day, about 14 years |
| **First download of 500 small secrets** | Tens of KiB | **About 5 MiB** |
| **Backup file of 500 small secrets** | Tens of KiB | **About 5 MiB** (gzip of base64 recovers roughly a quarter) |

Per-item signatures make small secrets expensive at rest and cheap to change. For about 100 users that is acceptable. If it
is not, the alternative is to sign less often, which gives up per-item attribution (section 12, option 5).

## 10. Backup, export, import and migration

- **File.** A `.fsv` is the root plus, for each compartment, its header and `items[]` holding the **latest event** of
  each item (tombstones included). The verifier is the same code as the hosted client. A backup does not need a second
  container. Gzip helps only with the base64 overhead and is optional (`.fsv.gz`). A tar-style archive would add a format
  with no benefit. A **backup with history** adds each item's earlier events and is owner-only.
- **Owner export** downloads the root, headers and the feed's latest items, verifies, and assembles the file.
  **Collaborator export** is one compartment file. This is format.md 12.9 with items in place of records.
- **Local-only vaults.** The file is the storage; the browser keeps it as one blob and rewrites it as it does now.
  The layout is the hosted layout, the transport differs. Personal use does not become slower. Hosted clients cache per
  object (the `bases` store already does).
- **Migration from v2 and the unreleased v3 draft.** After owner unlock, each private record is split into item events
  at `seq 1`, signed by the owner, op id random. Per-item authorship from the old record chain is **not** carried over,
  because those events never signed individual items. The old compartment chain is kept in the header as `legacy_chain`,
  with the limits that TASK-073 and TASK-077 already record. A failed migration leaves the stored bytes unchanged.
- **Import to hosted** reseeds into a **fresh identity**. A backup holds each item's latest event, which may be `seq 5`,
  with a header whose cutover lists and saved heads on existing devices refer to those sequence numbers, but a hosted
  object starts at `seq 1` (4.1). The owner client therefore builds a **new header** (new DEK, generation 1, no ladder
  or cutover list, current owner epoch) and creates each item afresh at `seq 1` from the verified plaintext, signed by
  the owner, keeping the `item_id`. The **vault and compartment ids are always new**, even if the service holds nothing
  under the old ones, because devices may still hold heads for them and a restart at `seq 1` would look like a fork or a
  rollback. Item **history, sequence numbers and heads are not preserved**; the backup remains the record of them. A
  backup with history is an archive, not an importable history, because old events at old generations would be refused
  (4.1, step 3). Putting the same vault back under the same id after data loss is a service restore (hosted-api.md
  11.2), not an import. Header and items upload through a pending vault and commits of at most 64 entries, as
  hosted-api.md 8.3 already allows.
- **Export is taken at a watermark over everything it reads.** An atomic multi-object commit (a rotation, an import
  batch) could otherwise be exported half-applied, and it changes the root and headers as well as items. The owner client
  records the versions of the root and every header and the `(epoch, changeSeq)` of each compartment, fetches the
  changed objects, then re-reads those versions and the feed from the watermark, and repeats until nothing has changed.
  The file records the watermark it was taken at.

## 11. Effect on the design documents and the tasks

Items marked (changes) are the ones this proposal changes. Everything else stays.

| Area | Effect |
|---|---|
| format.md 11.1 to 11.3 (changes) | A compartment is a header plus items. The compartment chain becomes the owner-only policy chain |
| format.md 12.4 to 12.6 (changes) | Object model, verification rules (section 4) and service checks (4.1) |
| format.md 14 (shrinks) | Item chains do not grow, so checkpoint and compaction apply to the header and the root only. `op_id` moves to the item event |
| sync.md 3 to 5 (simplifies) | Queue keyed by item; flush is one item write; conflict table replaced by section 5. S-1 to S-4 are replaced by PI-1 to PI-4 |
| hosted-api.md and OpenAPI (changes) | Object id grammar, change feed, collaborator version read, limits, capacity estimates, a `stale_policy` code |
| authorization.md, enrolment.md (stay) | Relationships and enrolment are per compartment |
| threat-model.md 7 (changes) | New leakage (9.1); a new threat for per-item activity visibility; HT-20 for resealing |
| TASK-067, 073, 075, 077 | **Re-scope before more code.** They verify and migrate a record-wide chain. The slot fold, owner epoch and policy statement work carries over; the signed message, the verifier entry point and the migration target change |
| TASK-074, 076, 068, 071, 072, 078 | Largely unaffected (policy statement, manifest of compartments, package boundaries) |
| TASK-052, 053, 060 | Unaffected. Authentication, relationships and release delivery can proceed now |
| TASK-054, 057, 058, 059, 070 | Re-scoped by TASK-080 as in sections 4 to 10 |

## 12. Alternatives considered

| | Description | Verdict |
|---|---|---|
| 1 | Keep per-compartment records (format 12) | Whole-compartment writes and collisions persist; sync.md 15 already named it as a gap |
| 2 | Per-item objects with one chain per compartment | Every item write extends the same chain tail, so writers to different items contend again. Rejected for this reason alone |
| 3 | **Per-item events, head only, history as service versions** | Proposed. One counter, no chain growth, contention only on the same item |
| 4 | Per-item objects that embed their whole chain | Each write re-uploads the item's growing history (3.5 KiB per event) and needs compaction. Worse than 3 for no gain, since the service keeps versions anyway |
| 5 | Items sealed without per-item signatures | Cuts small-secret size by about 40 percent, but removes attribution by key name, service enforcement that only slot holders write (D-16, P-6, P-17) and the signer-generation rule. Every slot holder holds the DEK, so AEAD alone does not say who wrote or whether they were authorised |
| 6 | An owner-signed item manifest | Detects withheld items but makes every add contend on the header. Replaced by tombstones, local heads and the optional checkpoint (section 6) |
| 7 | Field-level merge in the service | Impossible; the service cannot read content (D-16) |

## 13. Decisions

Approved 2026-12-18 by the owner: D-24 to D-29 as written, D-30 as amended. D-25 and D-26 were confirmed explicitly.

| ID | Proposed decision |
|---|---|
| D-24 | The item, not the compartment record, is the unit of hosted storage, versioning and concurrency. The compartment stays the unit of keys and authorisation. Reverses sync.md section 15 |
| D-25 | A stale write is **rebased and written as the next version** (last write wins) with `base_seq` as a signed, author-claimed overwrite label, per-field operation replay, a notice to the writer, and a "changed by" entry in the replaced author's Needs attention that does not depend on `base_seq`. Collaborators may read item versions written after they were added (access control, not cryptography); owner prune has a retention floor. Supersedes the 2026-12-17 "never last-writer-wins" decision and D-22 for items |
| D-26 | Item names are **not unique** within a compartment, because the service cannot enforce what it cannot read. Today `ErrItemExists` rejects duplicates. The client warns on a local duplicate. This is a behaviour change for the CLI, Wasm and web clients |
| D-27 | Removal is a tombstone. Withholding is detected by local heads, a full metadata list at session start, the compartment digest and the cutover list of each rotation. An on-demand owner item-set checkpoint is designed and not built |
| D-28 | Item counts, per-item sizes and per-item writer and timing become visible to the service. Documented, not mitigated |
| D-29 | Revocation uses the DEK ladder, an owner-signed cutover list committed conditionally on the compartment's change sequence, and incremental resealing (section 7). A write at a stale generation is refused, and events past the cutover at an old generation are invalid |
| D-30 | **Amended.** The format sets **no limit** on the number of items in a compartment or on the number of versions of an item (`seq` may reach 2^53 - 1, the JSON integer limit of format.md section 2, which cannot be exhausted in practice). The 2 MiB limit of D-10 applies **per item** (to be confirmed with the operator, since a compartment may now hold far more than 2 MiB). Quota counts versions as before. The service still advertises one operator-configurable ceiling on items per compartment in `getLimitsV1`, with a generous default (*assumption:* 10,000), because the header's cutover lists (section 7) and the metadata list grow linearly with the item count. It is configuration, not part of the format, and raising it needs no format change |

## 14. Out of scope

- Open compartments and the root. An owner editing from two devices still collides on the root. Moving open
  compartments onto items is a follow-up (new task) once this design is accepted.
- Merging inside a value (text diffs), real-time collaboration, a witness service, a read-only role (TASK-066).
- Chunking values above 2 MiB.
- Any code change. This is a design.

## 15. Acceptance cases

| ID | Case | Expected |
|---|---|---|
| PI-1 | Two collaborators edit different items at the same time | Both succeed; no 409 |
| PI-2 | B writes against version 3 after A wrote version 4 | 409, B fetches version 4, writes version 5 with `base_seq` 3. A sees "changed by B"; B sees the notice. Version 4 is recoverable |
| PI-3 | A changes the value while B renames the same item from the same base | Both changes are present in version 5; flagged only for fields both changed |
| PI-4 | A removes an item while B edits it | B's edit restores it; flagged; A told |
| PI-5 | Three writers contend for one item | Each ends up with a new version or, after five tries, a `contended` operation; nothing is dropped |
| PI-6 | A write succeeds and the client crashes; the retry is inside the idempotency window | Same result, no second event |
| PI-7 | As PI-6 after the window, with another writer in between | 409; the client walks versions back to its `base_seq`, finds its `op_id`, and does not apply twice |
| PI-8 | The service withholds an item the client has a head for | `unavailable`; a new device cannot tell (D-6) |
| PI-9 | The service serves an older version | Rollback refused by a client with a newer head |
| PI-10 | A collaborator submits `seq` or `prev` that does not follow the stored event | 422 or 409; nothing stored |
| PI-11 | A removed key signs an item at the new generation, or at the old one after rotation | Refused by the service and by clients |
| PI-12 | A collaborator writes an item while the owner reseals it | 409, fetch the `rekey` event, decrypt through the ladder, rebase; no "overwritten" flag for the owner's `rekey` |
| PI-13 | A compartment with more than 63 items is rotated | Header commit first, items in batches, reads work throughout, N-remaining is shown |
| PI-14 | Two items get the same name | Both stored; the client shows a warning |
| PI-15 | Many concurrent writers in one compartment and a reader on a cursor | The reader's cursor never skips a committed change |
| PI-16 | A `.fsv` assembled from hosted objects is imported to a hosted vault and exported again | Verifies; item ids and plaintext unchanged; sequence numbers restart at 1 and heads are new (section 10) |
| PI-17 | A tombstone is followed by an update by another writer | Item restored with `base_seq` flag; the tombstone remains in history |
| PI-18 | A removed holder signs a successor to an unresealed item at the old generation; a malicious service serves it | Refused: not in the cutover list; the service also refuses it as `stale_policy` |
| PI-19 | A client crashes after the service accepted a write; the retry occurs after restart | The stored prepared request is resent byte for byte; same result, no `idempotency_mismatch` |
| PI-20 | The owner prunes versions | Latest versions and versions inside the retention floor are refused; a client needing a pruned version keeps its work and does not guess |
| PI-21 | B overwrites A's change and C writes version 6 before A syncs | A's client examines version 5 as well as 6 and reports B's change |
| PI-22 | A collaborator signs a version far ahead of its head and the intermediate versions are unavailable | `unverified jump`; the head advances only on acknowledgement or a covering cutover |
| PI-23 | An item write queues behind a rotation commit on the compartment lock | The write is ordered after it, sees the new generation and gets `stale_policy`, never commits at the old one |
| PI-24 | `stale_policy` with a key still active, and with a removed key | Header refetched and verified; the operation is replayed at the new generation, or orphaned and exported |
| PI-25 | The client crashes between fetching feed entries and saving them | The cursor has not advanced; the changes are fetched again |
| PI-26 | The service omits a known item from the feed and the list | Reported `unavailable` at the next session start; not detectable on a new device (D-6) |
| PI-27 | A tombstoned item during rotation | Carried forward as an empty-body `rekey`; rotation completes only when no item of any kind is below the current generation |
| PI-28 | A nonce is replaced in a valid event | Signature check fails at the service and at clients |
| PI-29 | An offline client holds version 3 of an item, a rotation completes, and it then syncs to version 7 | The intermediate events at the old generation are proved as ancestors of the cutover entry; the head advances as `verified` |
| PI-30 | A second rotation starts before the first finishes | "Incomplete" counts every live item below the current generation; the UI never reports completion while one remains |
| PI-31 | The owner key is replaced and an item still carries a previous-epoch owner signature | Existing devices keep it; a new head signed at the old epoch is refused unless a cutover lists it; without one the item is `unverified` |
| PI-32 | The owner signs a cutover while the service has hidden an item the owner never saw | The cutover marks nothing about it; documented first-use limit |
| PI-33 | A database restore rewinds `changeSeq` | The service's `restoreEpoch` rises; clients get `epoch_changed`, relist from 0 and report rollbacks; a rotation commit with the old epoch fails |
| PI-34 | A backup from before a rotation is restored | The compartment is fenced (423 `restore_fence`) until the owner republishes or rotates again; no item is written under the old DEK |
| PI-35 | A feed entry's intermediate versions are pruned | The latest version is fetched; the item is stored `unverified jump`; the cursor advances |
| PI-36 | Two owner devices share the owner key; one overwrites the other's change | Flagged by `op_id`, not by signer |
| PI-37 | A deletes an item and B restores it | A is told "restored by B" although the tombstone has no plaintext |
| PI-38 | An export runs while a rotation commits | The watermark covers the root, headers and items; changed objects are refetched; the file never mixes the two states |
| PI-39 | A malicious service replays a pre-revocation header and then serves a successor signed by the removed key | The client's saved header head refuses the older header (rollback); the successor is refused as outside any cutover |
| PI-40 | A rotation completes and the cutover list is dropped; an offline client later verifies a jump over the old generation, including a tombstoned item | Old events are proved as ancestors of the `rekey` valid at the current generation; the tombstone was carried forward by an empty-body `rekey` |
| PI-41 | A fifth rotation is attempted while four cutover lists are retained | Refused until earlier resealing completes; the header stays within its limit |
| PI-42 | An owner-signed `rekey` that changes the plaintext | Shown as an ordinary change and notified; if the predecessor cannot be read, shown as `unverified rekey` |
| PI-43 | Restoring the same backup twice, then a client presents a cursor from before | The epoch comes from the audit stream, so the second restore has a different epoch; the cursor is rejected with `epoch_changed` |
| PI-44 | A fenced compartment is repaired from a stale header that still lists a removed key | The repair requires the owner to confirm the slot list against the audited removals; the new DEK is never wrapped to an unconfirmed slot |
| PI-45 | A relationship removal is acknowledged and the audit stream is unavailable at that moment | The service fails closed (503) and the removal is not acknowledged; no acknowledged removal is missing from the stream |
| PI-46 | The same vault is imported twice, or imported after the service lost its data | Each import gets new vault and compartment ids; no device head refers to them |
| PI-47 | A still-active collaborator signs a current-generation event whose predecessor is a successor forged with a removed key | Not accepted: only an ancestor of an owner-signed `rekey` or a cutover entry is vouched for; the forged event stays outside every cutover |
| PI-48 | An empty `rekey` after a live `put`, or a body `rekey` after a tombstone | 422 `invalid_transition` at the service; refused or `unverified rekey` at a client |
| PI-49 | The audit stream acknowledges an intent, the database commits, the `commit` append fails, then a restore predating the commit | The caller got 503; the unresolved policy intent fences the compartment (removals count as applied) until an owner-confirmed repair |
| PI-50 | A generation-raising header is sent by `putObjectV1`, or by `commitV1` without both preconditions | 422 `use_commit`; 422 `precondition_missing` |
| PI-51 | A fenced compartment is repaired without having reviewed a later relationship removal | The fence is not cleared; `reviewedAuditSeq` must cover every recorded removal |
| PI-52 | A body is substituted under another signer's valid event, with a different valid AEAD body | The client's `body_sha256` check fails before decryption |
