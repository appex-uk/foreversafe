# Hosted synchronisation, offline editing and freshness: draft design

> **Amended 2026-12-18 (TASK-080)** for per-item objects ([item-objects.md](item-objects.md), D-24 to D-30). The unit of
> sync is the **item**: sections 2 to 5 and 10 are rewritten and scenarios S-1 to S-4 and S-20 are replaced. Sections 6
> to 9 and 11 to 14 stand, with "record" read as "item" where the text is about content and "header" where it is about
> policy.

**Status: a design for TASK-050, approved 2026-12-17 (section 14), amended as above. Nothing here is implemented.** It builds on [format.md section 15](format.md#15-per-item-objects-normative-phase-3-design),
[authorization.md](authorization.md), [enrolment.md](enrolment.md) and
[threat-model.md section 7](threat-model.md#7-phase-3-hosted-deployment-threat-model).

Decisions already taken: users must be able to edit offline and reconcile later; the service never merges, because it
cannot read content (format.md 15.5); each **item** is its own versioned object, so a conflict is a conflict on one
secret (D-24, which replaces D-2's per-record granularity); the service enforces a version precondition on every write;
owner policy changes are owner-only (D-1); rotation is flagged and writes continue (D-14); a stale write is rebased and
becomes the next version, with the replaced value kept and flagged (D-25, which supersedes the earlier "never
last-writer-wins" decision and D-22 for items).

## 1. Principles

1. **No silent data loss.** A user's change is either applied, or kept as recoverable history and **flagged to the
   person whose value was replaced**, or kept locally as orphaned work they can export. It is never dropped without
   anyone being told (D-25).
2. **Local first, then ack.** A change is saved durably on the device before the interface says "saved".
3. **The client merges, on plaintext, the service only orders.** Conflict handling happens in the client against
   decrypted records.
4. **State is never implied.** The interface shows whether a record is synced, waiting, in conflict, unverified or
   failed. "Verified fresh" is never claimed without an anchor.
5. **Refuse rather than guess** when history looks wrong: rollback, fork, bad signature, or an unknown owner key.
6. **Policy changes need to be online.** Enrolling or retiring a key, rotating, creating or deleting a compartment, and
   replacing the owner key are online-only owner operations in the first release. Item edits are the offline operations.

## 2. Local state on a device

A device keeps, per signed-in user and vault, in durable storage (IndexedDB in the browser, an equivalent in the desktop
WebView):

| Store | Holds | Notes |
|---|---|---|
| `bases` | For each accessible header, item and the root: the last verified object bytes exactly as served, plus the service `version`. For items this includes the last live plaintext's ciphertext, so a restore after a tombstone can use it | Ciphertext only. Lets the user read offline after unlocking |
| `heads` | For each object: highest accepted head (an item's `{seq, event_hash}`, a header's chain head), the service `version`, when it was seen, how it was accepted (`synced`, `acknowledged-unverified`, `imported`, `unverified jump`), and for items the `op_id`s this device originated | Extends the existing per-vault head store, which survives deleting a vault. Never decreases except by an explicit user override |
| `cursors` | Per compartment: `{restore_epoch, change_seq}` last fully processed (item-objects.md 4.2), stored in the same transaction as the heads it covers | A cleared store simply relists from 0 |
| `pins` | The owner key history by epoch, `vault_id`, compartment ids (enrolment.md 4.1) | Confirmed by check code |
| `pending` | The queue of local operations and **prepared requests** (sections 3 and 4) | Sealed |
| `conflicts` | Local notes about unresolved overwrites, unverified jumps and orphaned work | No plaintext |
| `device` | A random device id used for idempotency keys | |

Persistent storage is requested and its state is shown (the existing behaviour, threat T-16). A cleared store loses
pending work, which is why section 3.4 insists on an unsynced counter and an export.

## 3. Offline editing

### 3.1 What may be done offline

Reading any item whose base is cached, after unlocking the key file; and item operations: add, update, remove and
rename. Everything in principle 6 of section 1 is refused with a message saying it needs a connection.

### 3.2 The pending operation

An edit changes the local working copy at once and appends one **operation** to `pending`. An operation is a **field
change** applied to whatever the item is when it is flushed, not a snapshot:

```
op = { op_id: 128 random bits, vault_id, compartment_id, item_id,
       base_seq,                       # the item's version the user was looking at (0 for an add)
       type: add | set | remove,
       set: { name?, kind?, mime?, value? },   # only the fields the user changed
       client_time }
```

**Sealing.** `pending` holds only ciphertext. Each operation is sealed with XChaCha20-Poly1305 under a queue key derived
from the user's own key material:

```
Q = HKDF-SHA256(ikm = key-file seed, salt = vault_id || compartment_id, info = "foreversafe/v3/pending-queue")
aad = enc("foreversafe/v3/pending", vault_id, compartment_id, op_id, device_id)
```

The queue key does **not** come from the DEK. A DEK can be rotated while the operations wait (section 7); a queue sealed
under it would become unreadable and the work would be lost. The key-file seed is what the user unlocks anyway. Tampering
with a queued operation fails authentication and the operation is flagged (S-19), not applied.

### 3.3 Sync only while unlocked

Producing events needs the signing key, so flushing happens only in an unlocked session. While locked the queue stays
sealed. A session flushes automatically, in the background, and on demand.

### 3.4 Not losing the queue

- The interface always shows the number of unsynced changes per vault.
- Signing out, locking with pending work, or closing the page shows a choice: **sync now**, **export unsynced changes**
  (a sealed file only that user's key can read), or **keep on this device**. There is no "discard" without an explicit
  confirmation that names the number of changes.
- Browser storage can be evicted; this remains a residual loss risk (S-14), stated in the user guide.
- A cap on queue size (operations and bytes, set from D-10) stops further offline edits with a clear message instead of
  failing later.

## 4. Flushing

One flusher per record at a time, enforced with a lock across tabs (Web Locks or an IndexedDB lease). Per record:

One flusher per **item** at a time, enforced with a lock across tabs (Web Locks or an IndexedDB lease). Items are
independent, so different items flush in parallel and never conflict. Per item:

1. **Prepare.** Fetch the current item (or take the cached one if the device already has the latest `eventHash`), verify
   it with the rules of format.md 15.4, and **replay the queued operations in order on the current plaintext**
   (section 5). Fold them into one event carrying their `op_ids`, with `base_seq` set to the oldest base the operations
   were made from. Seal and sign it.
2. **Persist the prepared request**: the exact request bytes and its `Idempotency-Key` go into the sealed `pending`
   store **before** anything is sent. A crash or timeout always **resends those bytes**; the event is never rebuilt,
   because a new nonce and signature would be a different body under the same key.
3. **Write** with `If-Match: <version>` and that `Idempotency-Key`.
4. **On success**, in one local transaction: store the new base, advance the head and cursor, record the `op_ids` as
   originated here, and remove the applied operations and the prepared request.
5. **On a version conflict**, go to section 5. A new prepared request replaces the old one.

### 4.1 Responses and retries

| Response or event | Meaning | Client action |
|---|---|---|
| 200, 201 | Accepted | Step 4 above |
| 409 `version_conflict` | The item moved | Fetch, verify, rebase and write the next version (section 5) |
| 409 `stale_policy` | The compartment's policy generation moved (rotation or revocation) | Fetch and verify the **header**; if the key is still active, re-unwrap, replay at the new generation and retry; otherwise orphan the operations (section 7) |
| 409 `epoch_changed` | The service was restored | Discard the cursor, relist from 0, report any rollback (item-objects.md 4.2) |
| 422 | The body failed the service's public-field checks | Stop, keep operations, show an error. Retrying cannot help; this indicates a client or tamper problem |
| 401 | Session ended or step-up needed | Re-authenticate, then continue |
| 403 or 404 on an item that was accessible | Relationship removed (authorization.md) | Section 7 |
| 423 `rotation_overdue`, `restore_fence` | The owner must rotate or repair the compartment | Keep the operations queued; tell the user |
| 429 | Rate limited | Wait for `Retry-After`, then back off |
| 503, timeout, network down | Service unavailable | State `offline`; exponential backoff with jitter from 1 s to 5 min; edits continue to queue |

Retries are safe because of idempotency: a repeat with the same key and body returns the original result and adds no
event; the same key with a different body is `422` (hosted-api.md section 4).

### 4.2 Crashes

| Crash point | Result |
|---|---|
| Before the operation is stored | The interface had not said "saved"; nothing to recover |
| After storing, before flushing | The queue is flushed at the next unlocked session |
| After preparing, before or while sending | The stored prepared request is resent byte for byte; the same key returns the original result if the service had accepted it (S-5) |
| After the service accepted, before the local transaction | The resend returns the original success and the client finishes step 4 (S-5) |
| As above, but the idempotency window has passed | The resend gets `409`. The client walks the item's versions back to its `base_seq` and looks for its own `op_id`s; if found, the operations are treated as applied. If a needed version has been pruned the client **does not guess**: the operations stay queued as `Needs attention` (S-6) |

## 5. Conflicts

There is no conflict *state* any more: a stale write is **rebased and becomes the next version** (last write wins), and
the replaced value is kept and flagged. The full procedure, the "changed by" and "restored by" notices and the cases are in
[item-objects.md section 5](item-objects.md#5-concurrency-last-write-wins-with-a-visible-marker). In summary:

1. On `409 version_conflict` the client fetches the current event, verifies it (format.md 15.4: signature, signer
   authority, cutover, ancestry), and **replays its field operations on the current plaintext**, so a rename and a
   value change by different people both survive and only two changes to the **same field** are last-write-wins.
2. It writes the next `seq` with `base_seq` unchanged. `base_seq` below the previous `seq` is the author's signed claim
   that they wrote without seeing the intervening versions.
3. It retries up to five times with jitter; then the operations stay queued as `contended`.
4. The writer is told what was replaced and can **Compare** or **Restore** it. The replaced author's client examines
   every version after its own head; a version that did not originate from its own `op_id`s (not a signer comparison,
   so a second device with the same key is flagged) and changes a field it last set puts the item in **Needs attention**
   as "changed by <key name>". A tombstone followed by a live event is reported to the deleting author as "restored by".
5. A removal against a changed item writes the tombstone and flags it; an edit against a tombstoned item restores it
   from the local base (or the earlier version, if readable) and flags it; with neither available the operation stays
   queued as `Needs attention` and nothing is guessed.
6. Only an item whose chain does **not** extend what the client holds is a rollback or fork (section 9), not a conflict,
   and nothing is rebased.

The user reconciles with the other author **out of band**; the system's guarantee is that the replaced value is
recoverable (service history, the replaced author's local base and the writer's fetched copy) and visible.

## 6. Owner operations and offline

Policy-changing operations are online-only (principle 6 in section 1). They use a version-checked multi-object commit (format.md 12.6) and
refuse to proceed on a stale base: the owner client fetches, verifies, and asks again. An owner's item edits behave like
a collaborator's.

## 7. Policy changes while a device is offline

| Change while offline | On reconnect |
|---|---|
| The user's account lost its relationship (removed, suspended or deprovisioned) | `403` or `404`. State `revoked`. Queued operations are **orphaned**: kept locally, never submitted, listed, and exportable as a sealed file. The user is told plainly and the service is not asked again until the state changes |
| The user's key was retired | The record opens no longer (no slot). State `revoked`; same handling |
| The DEK was rotated and the user's key kept | The client re-unwraps from its new slot, re-verifies, and rebases. The queue still opens because it does not depend on the DEK |
| Another key was enrolled or retired | Seen as a higher `policy_generation` or changed slots; verified (12.5); no effect on the queue |
| The owner key epoch moved | New owner-signed events are held back until the user confirms the owner key (format.md 13.3); the user's own writes continue |
| The record was deleted or withdrawn | State `unavailable`; operations kept as orphaned |

A removed or revoked writer's queued edits are never silently pushed, and never silently thrown away. If the owner wants
the content, the former collaborator can hand over the exported file out of band; that is a human decision.

## 8. What the client shows

Per vault and per record:

| Status | Meaning | Reads | Writes |
|---|---|---|---|
| Synced | Verified and up to date as of the last contact | Yes | Yes |
| Saved locally, waiting | Changes queued, service reachable | Yes | Yes |
| Offline | Service unreachable | From the cached base | Queued |
| Needs attention | Conflicts, orphaned work, rotation or owner-change confirmation | Yes | Yes |
| Unverified history | No trusted head yet (new device) | After acknowledgement (section 9.3) | After acknowledgement |
| Verification failed | Rollback, fork, bad signature, unknown signer, unknown owner key | **No** until the user overrides | **No** |
| Revoked | Access ended (section 7) | No | No; queued work kept |
| Unavailable | Record withdrawn or deleted | No | No |

"Synced" always carries the time of the last successful verified fetch, so a stale device does not look current.

## 9. History and freshness

### 9.1 What a client remembers

For every object it has accepted, the client stores the highest chain head `{seq, hash}`. Heads only increase. The
existing rule is kept: the heads survive deleting a vault, and an override (accepting an older or divergent copy) must be
explicit and makes that copy the new reference.

### 9.2 Verdicts on every fetch

`new` (no head yet), `same`, `extends`, `rollback` (shorter or older than the head), `fork` (a different chain at a
seq already accepted), and for hosted use `unverified` (no head and no anchor). `rollback`, `fork`, a signature or authority
failure, and an unknown owner key are all **Verification failed** (section 8). The existing `Extends` check on the chain
provides `rollback` and `fork`.

### 9.3 A new or restored device

A device with no head cannot tell a fresh history from a replayed one. It therefore:

1. Fetches, verifies the signatures and authority as usual, and shows a **summary** of what it found: the number of events,
   the time and signer name of the latest one, and the **head code** (below).
2. Marks the record `Unverified history` until the user **acknowledges** (D-21). The acknowledgement is stored
   with the head as `acknowledged-unverified`, so any later rollback below it is detected.
3. A **head code** is the sequence number and the first 12 hex characters of the head hash. The user may compare it with
   another of their devices or with the owner or a collaborator through a different channel. A mismatch at the same
   sequence number is a fork. This is optional and manual and is the cheapest equivocation check there is.

A device whose local state was restored from an older backup holds older heads. That is safe in one direction (the
service is ahead, so the verdict is `extends`) and weaker in the other (it would accept a rollback to a state at or above
its old heads). The interface shows when the heads were last updated.

### 9.4 Anchors (D-6)

| | Detects | Misses |
|---|---|---|
| **Local heads only (the first release, D-6)** | Rollback of any record to any client that has seen newer state, including an operator restoring an old backup once any active user returns (HT-40); modification; replay of old versions | First use on a device; a service that serves different valid histories to disjoint devices (equivocation, HT-3) |
| Independent witness | Also equivocation and rollback for new devices, if the witness is independent of the service operator | Needs a second party to run it; if it is run by the same people it adds little; it must itself be available |
| Public transparency log | As the witness, with public audit | Heavy; exposes object identifiers; not justified for one organisation |

Design hook, not built in the first release: clients may submit **head attestations** `{vault_id, object_id, seq, head}`
signed by the writer's key to a configured witness endpoint, and may ask it for the latest attestation of an object before
accepting a served head. The witness stores only these tuples and signatures, learns nothing about content, and a
mismatch is a `fork` or `rollback`. If the witness cannot be reached the status is `unverified`, not `verified`, and the
policy for acting on that is the same as for a new device. The hook changes no format.

### 9.5 What is not claimed

Freshness is **not proven** by any server timestamp, and a colluding service can serve different histories to disjoint
devices. A new device's first view is taken on trust plus acknowledgement. These are stated in the user guide and the
threat model (HT-3).

## 10. Growth and checkpoints

Item events do not form a chain inside one object: an item holds only its latest event and the service keeps the earlier
ones as versions, so **item objects do not grow** and need no compaction (item-objects.md section 4). What still grows is
the compartment header's owner policy chain and the root's owner chain, both written only by owner policy operations.

- The **owner** can append a **checkpoint** to the header's policy chain and later drop the events before it
  (format.md 14.2, header and root only). A checkpoint is owner-signed and binds the covered head, the policy generation
  and a hash of the slot set.
- Compaction is owner-only, online-only, and triggered by a chain length or size cap (hosted-api.md section 5).
- A client whose stored head lies **before** a checkpoint cannot prove that its old head is an ancestor of the retained
  chain. It still checks the owner signature, the epoch, the generation, and that the sequence number has not decreased.
  This narrows the fork check for the compacted region only.
- Item history lives in service versions. The owner's prune is bounded by the latest-version rule and the 30 day
  retention floor (item-objects.md section 8).

## 11. Limits

Numbers come from D-10 in TASK-051. The design needs: a maximum chain length or size before compaction; a maximum
number of queued operations and bytes per device; the idempotency window; the history retention; the maximum operations
per write; and the backoff ceiling (5 min above).

## 12. Format additions

[Format.md section 15](format.md#15-per-item-objects-normative-phase-3-design): the item event (with `op_ids`, `base_seq`
and kinds `put`, `tombstone` and `rekey`), the header's ladder and cutover lists, and the verification and service checks.
[Section 14](format.md#14-synchronisation-additions-draft-design-phase-3) still defines the `private_checkpoint` event for
the header and root. The pending-queue sealing in 3.2 is local and not a wire format.

## 13. Scenario review

| ID | Scenario | Expected |
|---|---|---|
| S-1 | Two devices edit different items of one compartment offline, then flush | Both flush with no 409 (item-objects.md PI-1) |
| S-2 | Both edit the same item (the same field) | The second gets 409, rebases and writes the next version; the first author is told "changed by" and the replaced value is recoverable (PI-2) |
| S-3 | One edits an item, the other removes it | The later write wins: a tombstone, or a restore with the edit; the other author is told (PI-4, PI-37) |
| S-4 | Both add an item with the same name | Both are stored; the client warns about the duplicate name (PI-14) |
| S-5 | The service accepts a write; the client crashes before recording success | The stored prepared request is resent byte for byte; the original success returns; no second event; the queue is cleared (PI-19) |
| S-6 | As S-5 after the idempotency window | 409; the client walks versions back to its `base_seq`, finds its `op_id`s and treats them as applied; if a version is pruned it keeps the work and does not guess (PI-7, PI-20) |
| S-7 | A collaborator is removed while offline with queued edits | 403 or 404; operations orphaned, not sent, exportable; user informed |
| S-8 | The DEK is rotated and the key retained, while a device is offline | Re-unwrap from the new slot, replay at the new generation, flush; the queue still opens (PI-24) |
| S-9 | The owner key epoch moves while a collaborator is offline | Owner events held back until confirmed; the collaborator's writes continue |
| S-10 | The service serves an older version to a device with a newer head | Verification failed (rollback); nothing is overwritten; operations kept |
| S-11 | Two valid but different histories for one record | Verification failed (fork); override is explicit |
| S-12 | A new device opens a record | Unverified history; summary and head code shown; acknowledgement stored as a head |
| S-13 | An operator restores an older service backup | Devices with newer heads report rollback at first contact; new devices cannot tell |
| S-14 | Browser storage is evicted with queued edits | Edits lost on that device; mitigated by the unsynced counter, persistence request and export; residual risk stated |
| S-15 | The user signs out with unsynced work | Choice of sync, export or keep; discard needs confirmation naming the count |
| S-16 | The service is down for days | Reads from cache; edits queue until the cap; then edits are refused with a message |
| S-17 | Many clients retry after an outage | Exponential backoff with jitter; `Retry-After` honoured |
| S-18 | Two tabs flush the same item | One flusher by lock; idempotency covers any duplicate |
| S-19 | A queued operation's ciphertext was altered locally | Authentication fails; operation flagged, not applied |
| S-20 | A device stays offline across a header or root checkpoint, or across a rotation | The head is before the checkpoint: owner signature, epoch, generation and sequence checks pass and the narrowed fork check is documented. After a rotation, the item's intermediate events are proved as ancestors of the cutover entry (PI-29) |
| S-21 | A write is rejected with 422 | No retry loop; operations kept; error shown |
| S-22 | An owner tries to enrol a key while offline | Refused: policy changes need a connection |

## 14. Decisions

Approved 2026-12-17:

| ID | Decision |
|---|---|
| D-6 | The first release uses local heads only. The witness hook (9.4) is designed but not built, and `unverified` is shown honestly. |
| D-21 | On a new device a one-time acknowledgement of an unverified history is enough; comparing a head code is optional. |
| D-22 | Conflict copies are written into the shared record, so the work is stored with the data. **Superseded for items on 2026-12-18 by D-25** ([item-objects.md](item-objects.md#13-decisions)): a stale write is rebased and written as the next version, with the replaced value kept in history and flagged. |

Approved 2026-12-18: D-24 to D-30, defined in [item-objects.md section 13](item-objects.md#13-decisions).

## 15. Out of scope for the first release

Merging at a finer grain than a field (text diffs inside a value); real-time collaboration; a witness service;
reclaiming old tombstones; open compartments as items (they remain whole-root, so an owner editing from two devices
still collides on the root); offline policy changes; background sync while locked.
