# ForeverSafe file formats, version 1

Normative for `.fsv` vault files, key files and recovery messages. Keywords MUST, SHOULD and MAY follow RFC 2119.
Design decisions are in [spec.md](./spec.md) (current phase) and the archived [phase documents](./spec.md#phases); adversaries and residual risks are in [threat-model.md](./threat-model.md).

## 1. Fixed cryptographic suite

There is no algorithm negotiation. The `version` field selects the whole suite.

| Purpose | Primitive | Source |
|---|---|---|
| Secret splitting | Shamir over GF(2^8), 32-byte secret | `internal/shamir` (copied from `../shamir`) |
| Share and owner wrapping | HPKE (RFC 9180) base mode: KEM `MLKEM768`, KDF `HKDF-SHA256`, AEAD `ChaCha20-Poly1305` | stdlib `crypto/hpke` |
| Vault contents | XChaCha20-Poly1305, 24-byte random nonce | `golang.org/x/crypto/chacha20poly1305` |
| Key file protection | Argon2id then XChaCha20-Poly1305 | `golang.org/x/crypto/argon2` |
| Key derivation from `S` | HKDF-SHA256 | stdlib `crypto/hkdf` |
| Audit signatures | ML-DSA-65 (FIPS 204), context `foreversafe/v1/audit` | stdlib `crypto/mldsa` |
| Hashes and MAC | SHA-256, HMAC-SHA256 | stdlib |
| Randomness | `crypto/rand` only (injectable in tests) | stdlib |

Verified on the target toolchain (go 1.27): `hpke.Seal`/`hpke.Open` with `MLKEM768`, `HKDFSHA256` and
`ChaCha20Poly1305` round-trip and build for `GOOS=js GOARCH=wasm`. A single-shot HPKE seal of a 33-byte share
produces 1137 bytes (1088-byte encapsulation, 33 bytes of data, 16-byte tag).

Sizes: ML-KEM-768 public key 1184 B, encapsulation 1088 B, private seed 64 B. ML-DSA-65 public key 1952 B,
signature 3309 B, private seed 32 B.

## 2. Encoding rules

- Files are UTF-8 JSON objects. Binary fields are base64url (RFC 4648 section 5) **without padding**.
  Readers MUST reject padding, whitespace inside values, non-canonical encodings and wrong lengths.
- Integers are JSON numbers within 0..2^53-1. Times are Unix seconds from the writer's clock (informational only).
- Readers MUST reject unknown fields, duplicate keys, a `format` mismatch and any `version` other than `1`.
- JSON is only a container. Nothing is signed or authenticated as JSON text. Every authenticated byte string is built
  with `enc(...)` below, so no JSON canonicalisation is needed and re-serialising a file is harmless.
- `enc(f1, ..., fn)` = for each field, a 4-byte big-endian length followed by the bytes. Integers inside `enc` are
  fixed-width big-endian (`u8`, `u32`, `u64`, `i64`); strings are their UTF-8 bytes.
- **Byte order:** every multi-byte integer, in `enc`, in the content length prefix (section 5) and anywhere else, is
  big-endian with an explicit width. Nothing is written in native byte order or by dumping structs. `i64` is
  two's-complement big-endian. Implementations on little-endian CPUs (x86, ARM, Wasm) must convert explicitly.
- Storage backends treat a vault as opaque bytes and MUST return exactly the bytes written. Writes are atomic
  (temp file and rename, or one IndexedDB transaction).
- Limits: vault file at most 64 MiB; content plaintext at most 32 MiB; recovery is either disabled (`k = n = 0`)
  or uses `2 <= k <= n <= 16`.

## 3. Key hierarchy

```
S (32 random bytes, the vault secret; never stored in clear)
 |- K_content = HKDF-SHA256(secret=S, salt=vault_id, info="foreversafe/v1/content",     32)
 |- K_audit   = HKDF-SHA256(secret=S, salt=vault_id, info="foreversafe/v1/audit-proof", 32)
 |- owner wrap:   HPKE seal of S to the owner ML-KEM key     (daily use)
 `- Shamir split: n shares of S, each HPKE-sealed to a contact (backup)
```

`S` is generated from `crypto/rand`, used in memory, and zeroised on a best-effort basis. It is never written
unencrypted anywhere and never sent over a network.

### Domain-separation labels

Every label is a distinct `info`/AAD prefix. Reusing one for another purpose is a bug.

| Label | Used in |
|---|---|
| `foreversafe/v1/content` | HKDF info for `K_content`; content AEAD AAD |
| `foreversafe/v1/audit-proof` | HKDF info for `K_audit` |
| `foreversafe/v1/owner-wrap` | HPKE info, owner wrap |
| `foreversafe/v1/share-wrap` | HPKE info, contact share wrap |
| `foreversafe/v1/share-return` | HPKE info, recovery response |
| `foreversafe/v1/audit-event` | start of the signed event message |
| `foreversafe/v1/audit` | ML-DSA signature context |
| `foreversafe/v1/owner-replaced` | HMAC input for the recovery proof |
| `foreversafe/v1/keyfile` | key file AEAD AAD |

## 4. Vault file (`.fsv`)

```json
{
  "format": "foreversafe-vault",
  "version": 1,
  "vault_id": "<16 bytes>",
  "created": 1796999999,
  "owner": {
    "kem_public": "<1184 B>",
    "sig_public": "<1952 B>",
    "wrap": "<1136 B: HPKE seal of S>"
  },
  "recovery": {
    "threshold": 3,
    "total": 5,
    "share_set": 1,
    "shares": [
      { "index": 1, "fingerprint": "<16 B>", "wrapped": "<1137 B: HPKE seal of share>" }
    ]
  },
  "content": { "nonce": "<24 B>", "ciphertext": "<padded plaintext + 16 B tag>" },
  "audit": [ { "seq": 0, "...": "see section 6" } ]
}
```

- `vault_id`: 16 random bytes, fixed for the life of the vault.
- `owner.kem_public`/`sig_public`: the **current** owner keys. `wrap` lets the owner key recover `S`.
- `recovery.share_set`: starts at 1 and increases on every re-split. Shares from different sets MUST never be
  combined.
- An owner-only vault uses `threshold: 0`, `total: 0`, and `shares: []`. No recovery request or recovery is possible
  for that policy. Earlier app versions reject this policy. Losing the owner key file or its passphrase means losing
  access permanently until a recovery circle is configured.
- `shares[].index`: the Shamir x-coordinate, `1..n`, unique. `fingerprint` = first 16 bytes of
  SHA-256(contact `kem_public`). Contact names, labels and public keys are **not** in the clear; they live in the
  encrypted content (section 5). A contact finds their entry by fingerprint of their own key.
- The vault MAY additionally be exported with the file extension `.fsv`; the extension has no semantic meaning.

### Wrapping

```
owner.wrap        = HPKE.Seal(owner.kem_public, HKDF-SHA256, ChaCha20Poly1305,
                              info = enc("foreversafe/v1/owner-wrap", vault_id), plaintext = S)

shares[i].wrapped = HPKE.Seal(contact_kem_public, HKDF-SHA256, ChaCha20Poly1305,
                              info = enc("foreversafe/v1/share-wrap", vault_id, u32 share_set,
                                         u8 index, u8 threshold, u8 total),
                              plaintext = share_i)       // 33 bytes from shamir.Split(S, n, k)
```

`share_i` MUST end with the x-coordinate byte and that byte MUST equal `index`; readers reject otherwise.
Because `info` binds the vault, set, index and policy, a wrapped share cannot be replayed into another vault,
set or slot.

### Create

1. Generate `S` and `vault_id`; generate or load the owner key file (section 7).
2. If recovery is enabled, `shares = shamir.Split(S, n, k)` and wrap each to its contact; wrap `S` to the owner.
3. Build the content plaintext (section 5) and seal it.
4. Append audit event 0, `vault_created`; write the file.

### Re-split (change contacts or policy without rotation)

The owner opens the vault, increments `share_set`, runs a fresh `shamir.Split(S, n, k)`, re-wraps every share,
updates the contact directory in the content, reseals the content (fresh nonce), and appends
`recovery_reconfigured`. `S`, `K_content` and the owner wrap are unchanged, and the content is resealed only to record the new contact
directory. Contacts need the updated file to find their reissued share. Old shares are **not** revoked
(see threat model T-8).
For an owner-only vault, enabling recovery installs at least two contacts and a valid threshold in one reconfiguration;
no one-contact intermediate vault is written.

## 5. Content

Sealed once per write with a fresh random nonce:

```
ciphertext = XChaCha20-Poly1305.Seal(K_content, nonce, padded_plaintext,
                                     aad = enc("foreversafe/v1/content", vault_id))
padded_plaintext = u32 json_length (big-endian) || json || zero bytes, total length rounded up to a multiple of 4096
```

Base compartment plaintext JSON (outer file `version` remains the integer `1`; detailed history uses `1.2` below):

```json
{
  "version": "1.1",
  "contacts": [
    { "index": 1, "label": "Alice", "fingerprint": "<16 B>", "kem_public": "<1184 B>" }
  ],
  "compartments": [
    { "id": "<UUID-v4>", "name": "personal", "description": "Default personal compartment",
      "created_at": "2026-12-15T00:00:00Z", "items": [
        { "id": "<UUID-v4>", "key": "github_pat", "kind": "password|note|document",
          "created_at": "2026-12-15T00:00:00Z", "updated_at": "2026-12-15T00:00:00Z",
          "value": "<text, or base64url bytes for documents>", "mime": "text/plain" }
      ] }
  ]
}
```

`mime` is optional. Compartment and item UUIDs are unique across the content, compartment names are unique in the
vault, and item keys are unique within their compartment. Timestamps are RFC 3339. Values are plaintext only inside
the already-encrypted content, not independently encrypted. Contacts remain in the content. The legacy flat content
has no content version (or `1.0`), with `contacts` and an `items` array whose fields are `id`, `kind`, `name`,
`created`, `modified`, `value` and optional `mime`; its timestamps are Unix seconds. On browser unlock or recovery
the client places those items in a new `personal` compartment, appends a signed `compartment_created` event and saves
the upgraded content. It retains item IDs, values, kinds, MIME types, timestamps and contacts. Older clients reject
the new content or new audit event types. Old backups remain usable and are migrated again when restored; the format
does not prevent use of an offline old copy.

For new owner changes to open compartments, content version `1.2` adds an encrypted `audit_details` array to the
compartment content. Each entry refers to an owner-chain sequence and contains an action and the relevant item and
compartment UUIDs and names, item kind, and, for renames and moves, the prior name or destination. It never contains
item values. Detail is recorded at the time of the change, remains after deletion or rename, and is checked against
the corresponding root event. Earlier events lack details unless they were actually recorded. The signed content
hash commits to the current encrypted detail array. Older clients that do not support version `1.2` cannot open
updated vaults; existing backups are unchanged. This does not add detail to private-compartment chains.

For example, `{"seq": 7, "action": "item_moved", "item_id": "<UUID-v4>", "item_name": "account",
"kind": "password", "compartment_id": "<UUID-v4>", "compartment_name": "personal",
"destination_id": "<UUID-v4>", "destination_name": "work"}` records a move. Other actions are `item_created`,
`item_updated`, `item_removed`, `item_renamed`, `compartment_created` and `compartment_renamed`; rename entries
include `previous_name`. Details are ordered by unique sequence and must agree with the signed root event's type and,
where present, compartment IDs.

The padded length is visible: five contacts' 1184-byte public keys alone fill three buckets (12288 bytes), so
expect a vault with a handful of contacts to start at about 38 KB on disk.

Padding hides exact size to 4 KiB granularity only. Whole-vault sealing keeps v1 simple; per-item sealing is a
later version.

## 6. Audit chain

Each event is an object:

```json
{ "seq": 0, "time": 1796999999, "type": "vault_created",
  "prev": "<32 B>", "content_sha256": "<32 B>", "payload": "<bytes>", "signature": "<3309 B>" }
```

```
message    = enc("foreversafe/v1/audit-event", vault_id, u64 seq, i64 time, type,
                 prev, content_sha256, payload)
signature  = MLDSA65.Sign(owner_sig_private, message, context = "foreversafe/v1/audit")
event_hash = SHA-256(enc(message, signature))
```

- `prev` is `event_hash` of event `seq-1`; 32 zero bytes for `seq = 0`. `seq` increases by exactly 1.
- `content_sha256` = SHA-256 of `enc(nonce, ciphertext)` of the content as it stands **after** the event.
- Event types and payloads (`payload` is the `enc(...)` shown):

| `type` | Written when | `payload` |
|---|---|---|
| `vault_created` | creation | `enc(u8 k, u8 n, u32 share_set, owner_sig_public[, default_compartment_uuid])`; legacy events have four fields |
| `content_updated` | any item add, replace, remove or rename, or contact-label change | empty |
| `compartment_created` | compartment creation or flat-content migration | `enc(compartment_uuid)` |
| `compartment_renamed` | compartment rename | `enc(compartment_uuid)` |
| `item_moved` | item move | `enc(source_compartment_uuid, destination_compartment_uuid)` |
| `recovery_reconfigured` | re-split or secret rotation | `enc(u8 k, u8 n, u32 share_set)` |
| `owner_replaced` | after recovery, new owner keys | `enc(new_sig_public, new_kem_public, proof)` |

- Signer rules: events are signed by the signer in force. The initial signer is `owner_sig_public` from
  `vault_created`. An `owner_replaced` event is signed by the **new** key, and from then on that key is the signer.
  `proof = HMAC-SHA256(K_audit, enc("foreversafe/v1/owner-replaced", prev, new_sig_public))`.
  The proof can only be checked by someone who holds `S`.
- Chain rules enforced by verifiers: `seq` runs 0,1,2,... and `prev` links each event; `vault_created` appears only
  first and with `share_set` 1; each `recovery_reconfigured` raises `share_set` by exactly 1; recovery is either
  disabled (`k = n = 0`) or `2 <= k <= n <= 16`;
  `content_updated` has an empty payload; payloads are at most 8192 bytes; `time` is non-negative but need not be
  monotonic; unknown event types are rejected.
- `time_proof` is an optional object `{ "service": "<name>", "proof": "<bytes>" }` on an event. It is **not** covered by
  the signature or `event_hash`, so a proof can be attached later. v1 writers omit it; verifiers do not interpret it.
- Event names never include secret names or contact names.
- Audit events are outside the encrypted content: compartment UUIDs and event types/times are visible to anyone
  with the file. Compartment names and secret values are not recorded in event payloads.

### Verification levels

1. **Structural**: parse, lengths, limits, indices, `share_set`.
2. **Public** (file only): signatures and the hash chain hold; the final signer equals `owner.sig_public`; the last
   event's `content_sha256` matches the stored content. `owner_replaced` events are reported as *unproven*.
3. **Secret-holder** (has `S`): level 2, plus the content opens, and every `owner_replaced` proof verifies.

Level 2 detects edits, deletions, reordering and mixed-in content. It cannot detect rollback to an older complete,
valid file, or wholesale replacement of the chain by someone who regenerates it with new keys. Clients SHOULD
remember the highest `seq` and head `event_hash` seen per `vault_id` and warn when they regress. Independent
external timestamping is phase 2 and will populate a new optional event field without changing existing events.

## 7. Key files

Owner key file and contact key file share one container. Private keys are never stored unprotected.

```json
{
  "format": "foreversafe-keyfile", "version": 1, "kind": "owner",
  "kdf": { "alg": "argon2id", "time": 3, "memory_kib": 65536, "threads": 4, "salt": "<16 B>" },
  "nonce": "<24 B>",
  "ciphertext": "<seed bytes + 16 B tag>"
}
```

```
key        = Argon2id(passphrase, salt, time, memory_kib, threads, 32)
plaintext  = owner:   ML-KEM-768 seed (64 B) || ML-DSA-65 seed (32 B)
             contact: ML-KEM-768 seed (64 B)
ciphertext = XChaCha20-Poly1305.Seal(key, nonce, plaintext,
                                     aad = enc("foreversafe/v1/keyfile", kind, "argon2id",
                                               u32 time, u32 memory_kib, u8 threads, salt))
```

- Readers MUST enforce a floor of `time >= 2` and `memory_kib >= 19456` and a ceiling of `memory_kib <= 1048576`.
  Parameters are authenticated by the AAD, so they cannot be downgraded in place. The floor stops a file that
  claims weak parameters from being accepted.
- The passphrase is used as its UTF-8 bytes with no normalisation, which can differ between input methods; a
  limitation recorded in the threat model.
- A key file does not contain its public keys; they are derived from the seeds. The owner client MUST check that the
  derived owner `kem_public` equals `vault.owner.kem_public` before opening a vault.

## 8. Recovery messages

Recovery needs only the vault file, the contacts' key files and out-of-band communication. No owner key and no
network are needed.

**Recovery request** (recoverer to each contact):

```json
{ "format": "foreversafe-recovery-request", "version": 1,
  "vault_id": "<16 B>", "share_set": 1, "request_id": "<16 B>",
  "recoverer_kem_public": "<1184 B>", "created": 1796999999 }
```

The recoverer creates a fresh ML-KEM-768 keypair for this request. Because contacts answer hours or days later, the
CLI stores the private key in a passphrase-protected key file of kind `contact` (section 7) until recovery finishes,
and tells the user to delete it afterwards.

**Share return** (contact to recoverer):

```json
{ "format": "foreversafe-share-return", "version": 1,
  "vault_id": "<16 B>", "share_set": 1, "index": 1, "request_id": "<16 B>",
  "sealed": "<1137 B>" }
```

```
sealed = HPKE.Seal(recoverer_kem_public, HKDF-SHA256, ChaCha20Poly1305,
                   info = enc("foreversafe/v1/share-return", vault_id, u32 share_set, u8 index,
                              request_id, SHA-256(recoverer_kem_public)),
                   plaintext = share_i)
```

Contact procedure: load the vault, find the entry by fingerprint, open `wrapped` with the contact key, show the human
`vault_id` (short form), `share_set`, `k`-of-`n` and the request fingerprint (first 8 bytes of
SHA-256(`recoverer_kem_public`)), and release only after the human confirms through an out-of-band channel.

Recoverer procedure: collect returns with the same `vault_id`, `share_set` and `request_id`, skipping any that do not
match or do not decrypt; with at least `k` usable shares, run `shamir.Combine` on a `k`-subset, derive `K_content` and
open the content. Shares carry no integrity, so a wrong share is only noticed when the content fails to open. When
more than `k` usable shares are available the recoverer tries every `k`-subset in lexicographic order (at most
C(16,8) = 12870) until one opens the content, so up to `usable - k` bad shares are tolerated; the bad contact is
still not identified.
On success the recoverer creates new owner keys, wraps `S` to them, appends `owner_replaced` and writes a **new**
vault file, leaving the original untouched. Contacts' shares and `share_set` are unchanged and remain valid. A
re-split is a separate step (TASK-007).

Messages are plain files or base64url text. They are not authenticated in v1 (threat model T-10, T-11).

## 9. Test vectors and conformance

TASK-004 produces a golden `.fsv` generated with injected deterministic randomness, plus golden key file,
recovery request and share return, checked into `testdata/`. Parsers MUST be fuzzed (TASK-009). A conformance test
asserts: round trip byte-identity, rejection of unknown fields, padding, wrong lengths, duplicate indices,
cross-vault and cross-set share replay, and mixed share sets.

## 10. Reserved for later versions

- `identity` on each contact for an authenticated key exchange (owner-designed, deferred).
- Optional `time_proof` field on audit events for OpenTimestamps/Arweave.
- Per-item content sealing and verifiable secret sharing. Secret rotation is implemented in the CLI; it cannot
  revoke access to older vault copies or previously copied plaintext.

## 11. Private compartments: normative Phase 2 design

Phase 2 changes the outer vault format to **version 2**. The exact JSON fields and migration parser are implemented
by TASK-040 and later tasks. Version 1 remains valid only for v1 clients and is not silently reinterpreted by them.
Version 2 keeps the v1 owner recovery secret `S`, owner and recovery slots, and owner-signing audit chain, but it does
not put private compartment plaintext in the owner-encrypted content.

Implemented Phase 2 status: private records, compartment key files, migration, scoped operations, owner recovery
rewrapping and automatic recipient revocation are present in the native, Wasm and browser stacks. Separate
per-compartment audit chains, record plaintext formats and deterministic golden vectors remain under verification
and must be pinned before the format is considered frozen for independent implementation.

**Implementation note (added with TASK-047).** Reading `internal/vault` shows that several authentication claims in
this section are design intent that the code does not yet implement: the recipient slot set and the set of private
records are not covered by any owner signature, and retired signers are accepted for events of any generation.
[Section 12.2](#122-findings-from-the-phase-2-code) lists them. Hosted use must not rely on them until section 12 is
implemented.

**TASK-067 implementation status.** The format-3 item/header implementation is complete for the scoped core: item events,
header policy chains, pinned-owner scoped sessions, sealed key names and policies, migration and manifest checks have
focused implementation and negative tests. Owner epochs and saved heads use fail-closed single-confirmed-owner behavior;
durable witness/freshness UI and full owner-transition support remain separate tasks (TASK-058 and TASK-069). The
per-item format does not make hosted use independently audited or production-ready.

### 11.1 Structure and key hierarchy

The outer owner-encrypted content contains recovery contacts, open compartments and owner-visible compartment
metadata. It MUST NOT contain private item names, values or item timestamps.

Each private compartment record is a separate versioned object in the outer format. It has a random UUID, one random
32-byte compartment DEK, a 24-byte random XChaCha20-Poly1305 nonce and ciphertext, an owner wrap, recipient slots and
an independently verifiable compartment audit head.

```
S
 |- owner KEM wrap: S to the owner ML-KEM key
 |- owner compartment wrap: XChaCha20-Poly1305(DEK) under K_owner_comp
 `- compartment recipient slot: HPKE wrap of DEK to recipient ML-KEM key

DEK
 `- private record: XChaCha20-Poly1305 of padded compartment JSON
```

`K_owner_comp = HKDF-SHA256(secret=S, salt=vault_id, info="foreversafe/v2/owner-compartment/<compartment_id>",32)`.
The compartment key file kind is `compartment`, uses key-file format version 2, Argon2id/XChaCha20-Poly1305 and a
96-byte plaintext seed: ML-KEM-768 seed (64 bytes) followed by ML-DSA-65 private seed (32 bytes). The KEM and signing
public keys are separately visible in each slot and are bound to one credential by a SHA-256 fingerprint of
`enc(vault_id, compartment_id, kem_public, sig_public)`. A slot is authenticated only against the owner-signed
policy hash and an independently verified out-of-band fingerprint.

### 11.2 Record and wrapping encoding

> **Superseded for v3 (2026-12-18):** the private record is split into a header and item objects, section 15. The wrapping
> rules below still apply to the header.

The private record plaintext is strict compartment JSON with `version: "2"`, name, description, UUID, timestamps and
items. Item names, values, kinds, MIME types and counts are encrypted. The plaintext is padded to a multiple of 4 KiB
as in section 5, with the same 32 MiB limit and zeroed padding. The record nonce is fresh from `crypto/rand`.
Record AAD is `enc("foreversafe/v2/record", vault_id, compartment_id, u32(policy_generation), u32(record_version))`.
The owner wrap nonce and ciphertext are separate 24-byte and 48-byte minimum fields; HPKE recipient wraps are
domain-separated with `foreversafe/v2/compartment-dek`, and MUST additionally encode vault ID, compartment ID,
policy generation, slot index and the combined recipient fingerprint.

The owner wrap MUST authenticate the DEK, compartment ID, policy generation and record generation. Owner unlocking
derives the owner wrap key from `S`, not from a compartment key. Recipient slots seal the same DEK and do not reseal
record ciphertext while adding a recipient. Slot removal does not alter the DEK. A slot with a mismatched vault,
compartment, generation, public key or fingerprint MUST fail closed.

The outer format reveals compartment UUID, open/private mode, record nonce/ciphertext size bucket, owner-wrap presence,
slot count and public fingerprints. It does not reveal private item names, values, kinds, MIME values, counts or
timestamps. Padding reveals only the 4 KiB plaintext bucket. It MAY reveal record and policy generation and the number
of audit events. Names and descriptions are still visible in the owner-encrypted content only to owner and recovery
sessions.

### 11.3 Policy, audit and scoped writes

> **Superseded for v3 (2026-12-18):** collaborators write item events, not a compartment chain; the policy chain is
> owner-only (15.1, 15.2). Slot membership, revocation and recovery rules below still apply.

The owner-signing audit chain has a policy head in every v2 vault. Owner policy events authenticate the private
compartment set, compartment mode, record version, policy generation, current record hash and the ordered recipient
slots. Each private record has a separate compartment chain whose events are signed by the owner or by a recipient
whose signing public key is present in an active slot at that policy generation.

The exact signed compartment-event message is:

`enc("foreversafe/v2/compartment-event", vault_id, compartment_id, u64(seq), i64(time), prev_event_hash,
u32(policy_generation), u32(record_version), record_sha256, payload, signer_fingerprint)`.

The event hash is SHA-256 of `enc(message, signature)`. ML-DSA-65 is the signing primitive and uses context
`foreversafe/v2/audit`. Payloads MUST contain no plaintext item names or values. Owner policy changes, not scoped
writers, are the only operations that may change the slot set, policy generation or compartment mode.

An authorised compartment writer MAY create, replace or remove items and rename item fields only inside their own
record. It MUST NOT read or modify open compartments, another private record, owner material, contact/recovery policy,
vault secret, slots or audit state outside that compartment. Owner sessions MAY read and update every compartment.
The compartment key cannot open `S` or sign owner-policy events. Record writes commit record ciphertext, one
authenticated compartment event and the policy-bound record hash atomically with no partial state.

All writers verify strict JSON, size limits, record and policy generations, slot membership, the compartment chain,
the policy head and record hash before accepting or applying an update. Rollback means a chain whose head is behind
the locally persisted head. A fork means a chain sharing neither the persisted head nor a proven successor.
Clients MUST refuse rollback and MUST refuse or prominently warn on fork and stale policy. A first-use client has no
trusted head and MUST establish the owner and recipient identities out of band; a locally restored backup is not
trusted freshness evidence. No local-only mechanism proves freshness when trusted history is itself restored to an older
copy.

Owner recovery changes the owner signing and KEM keys according to the v1 recovery proof. A compartment-only client
MUST NOT automatically trust a replacement signer solely because the replacement public key is in the untrusted file.
It accepts a recovery transition only by cached owner authority plus valid v1 `S` proof and owner-replaced audit
transition, or by explicit out-of-band confirmation. The policy and compartment credentials remain unchanged unless
the owner also performs an authorised policy update.

### 11.4 Migration and compatibility

Flat v1 and 1.1 vaults migrate only after successful owner unlock. The personal 1.1 compartment or a new personal
compartment for flat content is migrated as an **open** compartment in v2. Item identities, values, contacts and
recovery settings are preserved. Existing v1 audit events are retained and the v2 transition event is appended only
after its content and outer-format save can be completed atomically. A failed migration or save leaves the stored source
bytes unchanged and reports an unsaved migration. Automatic retry may re-read the source and must not duplicate IDs or
events. Existing v1 backups remain usable copies and old v1 clients continue to reject v2. V2 clients reject
unsupported outer or content versions explicitly.

Owner replacement and vault-secret rotation MUST rewrap every private record's owner wrap and preserve the active
compartment DEKs and recipient slots. Owner and recipient credentials are not changed merely by owner replacement.
Vault-secret loss, owner-wrap loss or fewer recovery shares than required remains loss of owner access; compartment
keys may still open their own records if the file and policy remain available.

### 11.5 Revocation and metadata limits

Adding a compartment recipient adds only a slot and wraps the current DEK; it MUST NOT reseal the record. Removing a
recipient is an owner-authorised policy operation. The vault generates a fresh DEK, reseals only the affected private
record, rewraps it for the owner and every remaining active recipient, advances the policy and record generations, and
commits the complete update atomically. A former key cannot decrypt the new ciphertext or recover the new DEK. It
can retain and use old vault files, copied plaintext and any previously recovered DEK.
The record retains public recipient signing and KEM information for retired slots so its historical
compartment audit events remain verifiable. Retired slots have no active wrapped DEK and cannot open new ciphertext.

Automatic revocation does not revoke an old copy, plaintext already disclosed or DEK caches in process or in key
holders' devices. Compartment key loss is not externally detectable; owner recovery can re-enrol a replacement
credential and revoke the lost recipient only when the lost holder is known and OOB re-enrolment has been performed.

### 11.6 Deterministic vectors and negative tests

Phase 2 implementation vectors use fixed randomness and a fixed vault UUID, compartment UUID and timestamps. Tests
MUST cover wrong compartment passphrases and wrong ML-KEM/ML-DSA credentials, altered owner and recipient wraps,
cross-vault, cross-compartment and cross-policy wrap substitution, slot public-key mismatch, removed and duplicate
slots, record ciphertext tampering, wrong DEKs, malformed and unknown fields, unsupported versions, generation
rollback, chain forks, stale policy, owner recovery transitions and automatic revocation. Tests MUST verify that private
plaintext is absent from the outer JSON and record lengths use the declared 4 KiB buckets. Each golden vector MUST pin
binary encoding, nonce, ciphertext, policy hash, audit event fields and signatures or a fixed test signature as
supported by the deterministic test harness.

## 12. Hosted storage and synchronisation: draft design (Phase 3)

> **Approved, being applied (2026-12-18, TASK-080):** [item-objects.md](item-objects.md) replaces the per-compartment
> record in 12.4 to 12.6 and 11.3 with a header plus one object per item.

**Status: a draft design for TASK-047. Nothing here is implemented.** The decisions in 12.10 are approved; the
details of encodings and limits are fixed in TASK-051 and the implementation tasks.
It builds on section 11 and on [threat-model.md section 7](threat-model.md#7-phase-3-hosted-deployment-threat-model).
Decisions already taken: the vault owner owns the whole vault and administers sharing (D-1); keys stay per compartment
and users move or share key files themselves (D-3); every registered key has a required name that appears in audit
history; names and private compartment contents stay out of plaintext (D-9 default).

### 12.1 Goals

1. The service stores opaque, versioned objects and enforces who may read or write each one. It never decrypts anything
   and never needs `S`, a DEK, a private key or a passphrase. It may parse the public record envelope and verify
   signatures over public fields (12.6).
2. A compartment collaborator receives only the one record they hold a key for, not the rest of the vault.
3. Edits to different compartments never conflict; edits to one compartment conflict only on that record, and the
   conflict is resolved by clients without data loss.
4. A malicious service, a malicious collaborator and a removed collaborator are each analysed in 12.7 and 12.8.
5. A local `.fsv` can be imported and exported (12.9).

### 12.2 Findings from the Phase 2 code

Read in `internal/vault` and `internal/app`. They are not theoretical: each changes what the hosted protocol must add.

| ID | Finding | Consequence |
|---|---|---|
| C-1 | `AddPrivateRecipient` appends a slot without any audit event, and no policy hash exists in the code although 11.3 describes one. The slot set is authenticated only by each slot's own fingerprint. | Anyone who can write the record and holds the DEK can add a slot for an accomplice, and verifiers cannot tell. A hosted verifier needs an owner-signed statement of the slot set (12.4). |
| C-2 | The owner audit chain (`Vault.Verify`) does not cover the set of private records. | Removing, replacing or adding a record in the file is not detectable from the owner chain. The hosted root needs an authenticated manifest (12.4). |
| C-3 | `VerifyOwners` accepts an event signed by any slot in `Slots` or `RetiredSlots`, whatever the event's policy generation. | A retired key's signature is valid for events after its retirement. Verifiers must check that the signer was active at the event's generation (12.5). |
| C-4 | Neither `ScopedSession.reseal` nor `resealPrivateAsOwner` increases `record_generation`; only the chain grows. | The record generation cannot serve as the object version. The chain sequence number and head are the record's history; the service keeps its own version counter (12.6). |
| C-5 | `app.UnlockScoped` parses and opens the record but does not verify the chain or pin the owner key; `verifyVault` is a separate call. | A scoped client must run the full record verification before trusting or writing (12.5). |
| C-6 | `ScopedSession.Bytes` returns the entire vault file with the changed record spliced in. | Scoped writes are whole-file writes today. A per-record object removes this (12.3). |
| C-7 | Verifying a record needs the owner signing-key history, which `Vault.Verify` takes from `vault_created` and `owner_replaced` events in the outer chain. A collaborator has no outer chain. | A collaborator pins the owner's signing key at enrolment instead, and an owner key change needs a user-confirmed transition (12.5). |

### 12.3 Alternatives considered

| | A. Whole-vault object | B. Root object plus one object per private record | C. As B, with server-side signature checks |
|---|---|---|---|
| Collaborator receives | Everything, including all other records, recovery `k`/`n` and the owner chain (F-1) | Their own record only | As B |
| Scope of a scoped write | The whole file; the server cannot check it (C-6) | One record; the service enforces it with ReBAC | As B, plus the service rejects writes signed by non-slot keys |
| Conflicts | Any two writers collide | Only writers of the same record collide | As B |
| Bytes per edit | Whole vault, up to 64 MiB | One record | As B |
| Server code | Opaque blob store | Opaque blob store with per-object ACL and versions | Also parses record envelopes and verifies ML-DSA signatures over plaintext fields; imports `crypto/mldsa` and hashing, and no decryption code |
| Closeness to `.fsv` | Identical | Same JSON per record; assembling the root and records gives a v2 or v3 `.fsv` | As B |
| Main drawback | Cannot give collaborators isolation | A second place (the manifest) must stay consistent with the records | A larger attack surface (the service parses hostile input) and format coupling (it must track version changes); it can check only public fields, never names, the policy statement or items |

**Decision D-16 (approved 2026-12-17): C, on one condition: the service decrypts nothing.** It may parse the public
record envelope and verify signatures over public fields, and nothing else (12.6). B remains the fallback if that
condition cannot be kept. A is rejected for hosted use because it defeats compartment isolation by construction.

### 12.4 Object model

> **Superseded (2026-12-18):** the record object is replaced by a header and item objects, 15.1. The root, manifest,
> policy statement and public slot authority below stay.

Each hosted vault has a random 16-byte `vault_id` (the same as in the file) and these objects:

| Object | Id | Contents | Readable and writable by |
|---|---|---|---|
| Root | `root` | Everything in a v2 `.fsv` except `private_records`: format, `vault_id`, owner keys and wrap, recovery block, sealed content (contacts, open compartments, **manifest**), owner audit chain | Vault owner only |
| Record | `record/<compartment_uuid>` (`record.<compartment_uuid>` in API paths, [hosted-api.md](hosted-api.md)) | One `PrivateRecord` exactly as in 11.2, with the policy statement below inside its sealed plaintext | Owner, and accounts with a collaborator relationship to that compartment |

**Manifest (new, owner-authenticated).** The root's sealed content gains `private_records: [{compartment_id,
policy_generation}]`, listing every private record that should exist. Because the content is sealed under `S`, bound to
the owner chain by the content hash, and changed only by owner operations, a missing, extra or older record is
detectable by the owner (closes C-2). It does not hold record heads, so collaborator writes never touch the root.

**Policy statement (new, owner-signed).** The sealed plaintext of each record carries a `policy` object:

```
policy = { policy_generation: u32, owner_epoch: u32,
           keys: [ { index: u32, fingerprint: 16 B, name: string, role: "write",
                     added_generation: u32, retired_generation: u32 | absent } ],
           signature: ML-DSA-65 by the owner key of owner_epoch }
signed bytes = enc("foreversafe/v3/policy", vault_id, compartment_id, u32(policy_generation), u32(owner_epoch),
                   enc(keys...))
context      = "foreversafe/v3/policy"
```

- `name` is required, 1 to 64 UTF-8 characters, no control characters, unique case-insensitively among all keys of the
  compartment, active or retired. It is fixed at enrolment; correcting it means revoking and enrolling again. Because
  it lives only inside the sealed plaintext, the service and anyone without the DEK never see it.
- Only the owner creates or changes the statement. A collaborator's write copies it verbatim, so a collaborator cannot
  rename, add, remove or re-role a key without breaking the signature. Revocation raises `policy_generation`, as in
  11.5. Enrolment keeps the generation, because adding a key does not reseal the record or rewrap other slots. The
  owner re-signs the statement on both. Verifiers require an exact match with `Slots`, so an older or newer statement
  for the same generation is rejected unless the slots were rolled back too, which the head checks in 12.5 catch.
- `role` has one value, `write`, in v1 of this design. The field is reserved so a read-only role can later be
  enforced by verifiers (events signed by a read key are rejected). See D-15.
- Resolves C-1: the set of active keys in `policy` must equal the set of `Slots` (index and fingerprint).

**Public slot authority (new, owner-signed events).** A verifier that cannot decrypt, including the service, still needs
to know which keys are authorised. The chain gains an owner-signed event `private_recipient_enrolled` with payload
`enc(u32 index, fingerprint, u32 policy_generation)`; the existing `private_created` and `private_recipient_revoked`
events already mark the start and the retirement of keys. The authorised slot set at any point of the chain is the
fold of these owner-signed events, so it is derivable from public data. Clients additionally require the fold, the
`policy` keys and `Slots` to agree. Key names stay out of these events; they appear only in the sealed statement.

Audit events keep carrying only `signer_fingerprint`. Clients display the key name by looking the fingerprint up in the
policy statement, and display `owner` for the owner's fingerprint. A retired key's name stays in the statement so older
events still resolve.

### 12.5 Verification rules for a fetched record

> **Amended (2026-12-18):** steps 5 and 6 below are replaced by 15.4 for items; steps 1 to 4 verify the header.

A client MUST do all of these before showing or writing, and again after any fetch that changes the version:

1. Parse strictly and apply the size limits of section 2 and 11.2.
2. Unwrap the DEK from its own slot (this fails closed on a wrong vault, compartment, generation or fingerprint) and
   open the record.
3. Verify the policy statement's signature against the **pinned owner signing key of its `owner_epoch`** (13.3), check
   that its generation equals the record's, and that its active keys equal both `Slots` and the slot set folded from
   the owner-signed events. Check its own fingerprint is active.
4. Verify the chain: signatures, linkage, record hash on the latest event, and that each signer is the owner key of
   the event's `owner_epoch` or a key that was active at the event's `policy_generation`
   (`added_generation <= generation < retired_generation`), using the folded set, and that owner epochs obey 13.3. This
   closes C-3.
5. Check that the chain extends the head previously accepted for this record (`ChainHead`, `Extends`). A shorter chain is
   a rollback and a different successor is a fork; both are refused unless the user insists. With no stored head the
   result is `unverified`, never `verified` (see D-6).
6. Persist the new head locally before reporting success.

The **pinned owner signing keys** are given to a collaborator in the access bundle (13.2) together with `vault_id`, the
compartment UUID and their slot index, and checked through the check-code process in
[enrolment.md](enrolment.md#41-steps). A later event signed under a higher owner epoch than the confirmed one is held back
until the user confirms the change out of band (C-7, F-7, 13.3). The owner client runs the same rules plus the manifest
check.

### 12.6 Versions, conditional writes and atomicity

> **Amended (2026-12-18):** the service-side checks below are replaced by 15.5 and
> [hosted-api.md section 6](hosted-api.md#6-service-side-checks-mapped-to-responses). The version counter, idempotency,
> history, multi-object commit and delete rules stay, as amended in hosted-api.md.

- The service assigns each object an integer `version` (1, 2, ...) and records `body_sha256`. The record's own history
  is its chain, not this counter (C-4).
- **Create:** `If-None-Match: *`. **Update:** `If-Match: <version>`. The service checks authorisation and the version
  in one transaction and returns the new version, or `409` with the current version and no body. It never merges.
- **Idempotency:** every write carries a client-generated `Idempotency-Key` (128 random bits). A repeat with the same
  key and body returns the original result; the same key with a different body is `422`. The service stores keys for a
  window agreed with the operator (D-10).
- **History:** the service keeps previous versions of every object for a retention agreed with the operator, so an owner
  can restore an earlier record version and an investigator can match a write to its author.
- **Multi-object commit:** owner operations that change more than one object (create or delete a compartment, enrol,
  revoke and rotate, change the manifest) use one all-or-nothing request carrying `{object, expected_version, body}`
  entries. If the service lacks it, the fallback order is record first and root second, and a client that finds the root
  manifest behind a record (higher `policy_generation`) treats it as an incomplete commit and finishes it. Collaborators
  are never affected by a pending root update.
- **Delete** is owner-only and leaves a tombstone version; a collaborator sees `unavailable`, not a proof of deletion.
- **Pending rotation.** When the service removes a collaborator relationship it marks the record `rotation_pending` until a
  record with a higher `policy_generation` is committed. Behaviour of writes meanwhile is D-14.
- Limits, quotas and retention numbers are set in TASK-051 from D-10. The design assumes each edit rewrites the whole
  record (up to the 32 MiB plaintext limit). Chain growth needs a checkpoint or compaction rule, left to TASK-050.

**Service-side checks (D-16).** On every record write, after authorisation and the version check, the service verifies
only public data:

1. The body parses strictly as a record envelope, within size, bucket and field-length limits.
2. The submitted chain extends the stored chain exactly: the stored events are an unchanged prefix and at least one
   new event follows. A rewritten, shortened or forked history is rejected (`422`). The one exception is an owner
   compaction (14.2).
3. Every new event's ML-DSA signature verifies, and its signer is the owner or a key in the slot set folded from the
   owner-signed events up to that point. Owner-only event types (`private_recipient_enrolled`,
   `private_recipient_revoked`) must be signed by an owner key.
4. `Slots`, `RetiredSlots` and `policy_generation` in the body equal the folded result; they change only through an
   owner-signed event.
5. The latest event's `record_sha256` equals the hash of the submitted record ciphertext.

The owner's public signing-key history is read from the plaintext audit events of the stored root (`vault_created`,
`owner_replaced`); the service does not check the secret-dependent replacement proof (F-7), so an `owner_replaced`
event is not applied at once: it is held for a cancellable delay and can be cancelled by a signature from the current owner key
(D-23, [hosted-api.md section 8.5](hosted-api.md#85-owner-key-replacement-d-23)). The service **never**
decrypts, unwraps, derives or holds any key, and cannot see the policy statement, key names, the manifest or any item.

These checks protect against malicious or faulty *clients* (a collaborator, a buggy build). They are not a security
boundary against the service itself: a compromised service can skip them, so clients repeat every check in 12.5.

Dependency rule: the code that does the checks lives in a service-safe package with the direct-import allowlist in
[hosted-api.md 12.1](hosted-api.md#121-the-import-boundary). Its resolved graph forbids `crypto/hpke`, `crypto/mlkem`,
`x/crypto` (AEAD and Argon2), `crypto/hkdf`, `internal/shamir` and the key-handling parts of `internal/crypto`.
The shared encoding helpers live outside `internal/crypto`; the hosted service's own dependency-graph check remains
part of TASK-054.

### 12.7 What the service learns

| Visible to the service (and anyone who can read its storage) | Not visible |
|---|---|
| Account identifiers, relationships, roles, sign-in and request times, IP addresses | Item names, values, kinds, MIME values, counts, timestamps inside records |
| Object ids (`vault_id`, compartment UUIDs), sizes (4 KiB buckets plus tag), version history, `body_sha256` | Compartment names and descriptions, contact names, open-compartment contents |
| Per record: generations, slot count, slot public keys and fingerprints, wrapped DEKs (ciphertext), chain events with type, time, sequence, signer fingerprint | Key names, `S`, DEKs, private keys, passphrases |
| Root: owner public keys, wraps, recovery `k` and `n` and share fingerprints, owner chain (including the owner's signing-key history the service reads) | The manifest, which sits in sealed content |

A collaborator sees only their own record's row, plus nothing from other records or the root. They do learn the slot
count and co-holders' fingerprints, and they see event times and types for that compartment. Padding does not hide
activity patterns.

### 12.8 Adversary walk-through

**Malicious or compromised service**

| It can | Effect | Detection or limit |
|---|---|---|
| Read everything it stores | Ciphertext, public keys and the metadata in 12.7 | Unavoidable; confidentiality rests on the client (HT-1, HT-33) |
| Withhold, delete or delay an object | Denial of service | Collaborator sees `unavailable`; owner sees a manifest entry with no record (P-11) |
| Serve an older valid version | Rollback | Detected by a client holding a newer head (step 5); `unverified` on a new device (P-7) |
| Serve different valid histories to different users | Equivocation | Undetected without a witness (D-6, P-12) |
| Modify a record body | Corruption | AEAD, record hash or chain signature fails |
| Add a slot or swap a public key in a record | Would grant access to an attacker's key | Slot set must match the owner-signed events and policy statement (P-4); wrap needs the DEK, which the service lacks |
| Substitute a collaborator's public key during enrolment | Owner wraps the DEK to the attacker | Owner verifies the fingerprint out of band before enrolling (HT-2, P-5) |
| Add relationships | Account can fetch ciphertext | No key, no plaintext |

**Malicious authorised collaborator**

| It can | Effect | Detection or limit |
|---|---|---|
| Write garbage or delete items in their record with valid signatures | Content damage to that compartment only | Version history and owner restore; the event names the key and the service log names the account (P-15) |
| Copy plaintext and the DEK | Disclosure | Cannot be prevented or revoked retroactively |
| Add a slot for an accomplice | Extra holder | Rejected by the service (no owner-signed enrolment event) and by verifying clients (P-4, P-16) |
| Re-upload an older record version | Rollback of their own record | Rejected by the service (chain does not extend the stored chain, P-18) and by clients with a stored head (P-7) |
| Write to another record or the root | None | Service ACL denies; the service and clients also reject events from keys not authorised for that record (P-6) |

**Removed collaborator**

| It can | Effect | Detection or limit |
|---|---|---|
| Fetch the record | Denied by the service immediately | Relationship removal |
| Use old copies and the old DEK | Reads old data | Permanent; stated in the documentation (HT-20) |
| Sign events after retirement | Rejected | Generation rule (P-17) |
| Read ciphertext sealed after rotation | Cannot | New DEK, not wrapped to their key |

### 12.9 Import, export and compatibility

- **Import (owner).** A v1 or v1.1 file is first migrated locally by the existing owner-unlock migration; then a v2 file is
  split into a root and records. Because the policy statement and manifest are new, the owner client adds them while
  uploading (resealing each record at a higher `record_generation` and signing a statement for its current slots).
  The hosted vault is created as `pending` and becomes visible only after the multi-object commit succeeds, so a failed
  upload leaves the local file unchanged and no partial vault (P-13).
- **Export (owner).** The owner client downloads root and records, verifies them, and assembles a `.fsv`. It is valid
  under the v3 rules; for a local v2-only client the statements and manifest are dropped, which loses key names for
  attribution but not the chains. Byte identity with the uploaded file is not required, because nothing is signed over
  JSON text (section 2).
- **Export (collaborator).** Only that record, as a record file. A collaborator cannot produce a `.fsv` (P-14).
- **Versioning.** The statement and manifest are a format and content version bump ("3"). Hosted clients reject versions
  they do not know. Existing local-only vaults and clients are unchanged (HG-7).

### 12.10 Decisions

Decided 2026-12-17:

| ID | Decision |
|---|---|
| D-13 | Approved: format and content version 3 adds the owner-signed policy statement (key names, active and retired generations), the owner-signed `private_recipient_enrolled` event and the root manifest. |
| D-14 | Approved: while a rotation is pending, writes are accepted and flagged, the owner is notified, and writes are blocked after an operator-set limit. |
| D-15 | Deferred: no read-only collaborator role in the first hosted release. Everyone with a key can write. The statement's `role` field is reserved so a later release can have verifiers reject events signed by a read-only key; tracked as TASK-066 in the specification. |
| D-16 | Approved: the service may verify signatures over public fields (alternative C) provided it decrypts nothing (12.6). |

### 12.11 Concrete cases for verification

> **Amended (2026-12-18):** see 15.8 for the cases restated for items (PI-1 to PI-52 in item-objects.md).

These are the design's acceptance cases. The later tasks implement them as tests; here each states the expected result.

| ID | Case | Expected |
|---|---|---|
| P-1 | Two collaborators edit one record from the same version | Second write gets `409`; client refetches, verifies the chain extends its base, replays its item operations, keeps both on an item clash as a named conflict copy |
| P-2 | Two collaborators edit different records | Both succeed; no conflict |
| P-3 | A collaborator writes with an old version after the owner rotated the DEK | `409`; after refetch the client unwraps the new DEK if still in the statement, otherwise its queued operations are kept as orphaned and not submitted |
| P-4 | A slot is added to a record by a collaborator or the service | Rejected by the service (no owner-signed enrolment event) and by verifying clients (active keys differ from the signed events and statement). A vector on the current v2 code documents that v2 accepts it |
| P-5 | The service swaps a collaborator's public key in the enrolment bundle | Owner's out-of-band fingerprint check fails; the owner-signed statement records only the verified fingerprint |
| P-6 | A collaborator submits writes to another record or the root | Service returns `403`; if a malicious service stores it, owner and other clients reject events whose signer is not authorised for that record |
| P-7 | An older valid record version is re-uploaded or served | Clients with a stored head refuse (rollback); a new device shows `unverified` |
| P-8 | A client retries a write after a timeout | Same `Idempotency-Key` returns the original result without a duplicate chain event; a different body under the same key is `422` |
| P-9 | An owner multi-object commit fails midway | No object changes; with the fallback ordering a later sync detects manifest-behind and completes it |
| P-10 | A removed account presents the old key file | Service denies; an old copy opens old data only; the post-rotation record cannot be opened |
| P-11 | The service deletes or withholds a record | Collaborator sees `unavailable`; owner reports a manifest entry with no record |
| P-12 | The service shows two clients different valid histories | Not detected; both report `unverified` until a witness exists (D-6) |
| P-13 | Import a v2 `.fsv` with open compartments and two private records, then export | Verification passes after import and export; the failed-upload variant leaves the local file unchanged and creates no visible vault |
| P-14 | A collaborator tries to export the vault | Only their record is exportable |
| P-15 | Key `alice-laptop` is used from account `bob` | Chain event resolves to `alice-laptop`; service log shows account `bob`, object, version and `body_sha256`; the two records can be joined |
| P-16 | A collaborator alters a key name in the statement they carry | Statement signature fails; write rejected by verifiers |
| P-17 | A retired key signs an event after its retirement | Rejected by the generation rule, by the service and by clients |
| P-18 | A collaborator uploads a record whose chain rewrites, shortens or forks the stored history | Service returns `422` (stored events must be an unchanged prefix); a malicious service that stores it is caught by clients with a head |
| P-19 | Inspect the hosted service's dependency graph | It contains signature and hash packages but none of the decryption, unwrapping, key-derivation or key-file packages of 12.6 |
| P-20 | A write signed by an authorised key reaches the service with a forged `record_sha256` or a body that differs from the hashed ciphertext | Service returns `422` (check 5) |

## 13. Enrolment messages and owner epochs: draft design (Phase 3)

**Status: draft design.** A standalone signed enrolment request is implemented and tested; the access bundle, owner
epochs and risk acknowledgement remain unfinished under TASK-069. Format 3 integration depends on completing TASK-067
and TASK-068. The ceremonies that use them are in [enrolment.md](enrolment.md).

### 13.1 Enrolment request (collaborator to owner)

```json
{ "format": "foreversafe-enrolment-request", "version": 1,
  "kem_public": "<1184 B>", "sig_public": "<1952 B>",
  "proposed_name": "alice-laptop", "created": 1796999999,
  "signature": "<3309 B>" }
```

```
signed bytes = enc("foreversafe/v3/enrolment-request", kem_public, sig_public, proposed_name, i64(created))
signature    = ML-DSA-65 by sig_public's key, context "foreversafe/v3/enrolment"
```

- Strict parsing, no unknown fields, the length rules of section 2. `proposed_name` follows the name rules of
  [enrolment.md section 5](enrolment.md#5-key-names); the owner's final name may differ and is the one that is signed.
- The signature proves possession of the signing key and detects damage in transit. It does not authenticate the sender:
  that is the check code on the key fingerprint, `SHA-256(enc(kem_public, sig_public))`.
- The request names no vault or compartment, so one key can be enrolled elsewhere. `created` is informational.
  A replayed request is harmless because the owner confirms the check code and chooses the name each time.

### 13.2 Access bundle (owner to collaborator)

```json
{ "format": "foreversafe-access-bundle", "version": 1,
  "vault_id": "<16 B>", "compartment_id": "<uuid>", "slot_index": 3,
  "policy_generation": 2, "owner_epoch": 1,
  "owner_keys": [ { "epoch": 0, "sig_public": "<1952 B>" }, { "epoch": 1, "sig_public": "<1952 B>" } ],
  "locator": "https://vault.example.org/", "created": 1796999999,
  "signature": "<3309 B>" }
```

```
signed bytes = enc("foreversafe/v3/access-bundle", vault_id, compartment_id, u32(slot_index), u32(policy_generation),
                   u32(owner_epoch), enc(owner_keys...), locator, i64(created))
signature    = ML-DSA-65 by the owner key of owner_epoch, context "foreversafe/v3/access"
```

- `owner_keys` lists every owner signing key by epoch, contiguous from 0 to `owner_epoch`, at most 64 entries. The key
  of `owner_epoch` is the signer.
- The collaborator recomputes the **owner fingerprint** of the signing key (`SHA-256(enc("foreversafe/v2/owner",
  sig_public))`) and must type the owner's check code before anything is pinned. The earlier keys are trusted only
  because the confirmed key signed the list.
- `slot_index` and `policy_generation` are hints. The record, verified by 12.5, is authoritative. `locator` is a
  hint covered by the signature so a relay cannot redirect a client to another service unnoticed.
- The pin is `{vault_id, compartment_id, owner_keys}`. Pins are local; a new device needs the bundle and the check code
  again.

### 13.3 Owner epochs

- The owner signing key at vault creation has epoch 0. Each `owner_replaced` event in the root's owner chain raises the
  epoch by one. The service reads the current epoch from the root's plaintext events (12.6).
- From format version 3, record events use the label `foreversafe/v3/compartment-event` and sign one more field:

```
enc("foreversafe/v3/compartment-event", compartment_id, u64(seq), i64(time), prev, u32(policy_generation),
    u32(record_generation), record_sha256, payload, signer_fingerprint, u32(owner_epoch))
```

  An owner-signed event carries its signing key's epoch. An event signed by a collaborator key carries the epoch of
  the owner key that collaborator has pinned; it is informational and MUST NOT exceed the current epoch.
- Rules for owner-signed events and policy statements:
  1. They verify only against the owner key of their stated epoch.
  2. Along one chain the epoch of owner-signed events never decreases.
  3. A verifier that has confirmed epoch `E` rejects a **new** owner-signed event with an epoch lower than `E`. The
     service applies the same rule with `E` equal to the root's current epoch (an addition to the checks in 12.6).
  4. An epoch above the confirmed one is held back until the user confirms the new owner key (13.2).
  5. A policy statement signed in an earlier epoch stays valid for exactly the slot set it describes; later changes are
     signed under the current epoch.
- The recovery proof inside `owner_replaced` is still checkable only by someone who holds `S` (F-7). Collaborators rely
  on the check code, not on that proof.

### 13.4 Root event added by TASK-049

`risk_acknowledged` is an owner-signed event in the root chain with payload `enc(u32(text_version), u8(recovery_configured))`.
It is appended at hosted vault creation and when the recovery circle is removed ([enrolment.md section 11](enrolment.md#11-owner-risk-acknowledgement-at-vault-creation-ig-11)).

### 13.5 Required negative tests

Request with an invalid signature, altered public key, unknown field, bad name, or duplicate name; bundle with an
altered vault id, compartment id, slot index, locator or key list, a non-contiguous epoch list, or a signer that is not
the key of `owner_epoch`; an owner-signed event with a lower epoch than the confirmed one, a decreasing epoch within a
chain, and an epoch above the current one; a statement from an earlier epoch whose slot set no longer matches the record.
Deterministic vectors fix the request and bundle bytes and their signatures.

## 14. Synchronisation additions: draft design (Phase 3)

**Status: a draft design for TASK-050. Nothing here is implemented.** Part of format version 3 (D-13), built by TASK-067
and the sync tasks. The behaviour that uses them is in [sync.md](sync.md).

### 14.1 Operation identifier in item events

From version 3 the payload of `private_item_added`, `private_item_updated`, `private_item_removed` and
`private_item_renamed` is `enc(item_id, op_id)` with `op_id` 16 random bytes. A client that replays a queued operation
reuses that operation's `op_id`; any other writer uses a fresh random one. `op_id` carries no information about the item.
Its purpose is that a client whose write may have succeeded can find its own operations in the chain and not apply them
twice ([sync.md section 4.2](sync.md#42-crashes)). A payload with another field count or an `op_id` of the wrong length is
rejected.

### 14.2 Checkpoint event and compaction

`private_checkpoint` is an owner-signed event appended at the tip, with `seq = covered_seq + 1` and `prev` equal to the
hash of the event at `covered_seq`:

```
payload = enc(u64(covered_seq), covered_head (32 B), u32(policy_generation), slot_set_hash (32 B))
slot_set_hash = SHA-256(enc(for each active slot in index order: u32(index), fingerprint))
```

- It carries the signer's `owner_epoch` (13.3) and obeys the epoch rules. Collaborator keys cannot sign it.
- **Compaction.** A later owner write MAY drop every event before the latest checkpoint. The served chain then begins with
  a checkpoint whose `prev` refers to an event that is not served. Sequence numbers do not restart.
- **Verification of a chain that begins with a checkpoint:** the first event must be a `private_checkpoint`; its
  `prev` is not checked against zero; the initial state is the checkpoint's `policy_generation` and `slot_set_hash`, which
  must equal the record's; all other rules of 12.5 apply to the events after it.
- **Service check (addition to 12.6):** a compaction write is accepted only if the new first event is an owner-signed
  checkpoint whose `covered_head` equals the stored hash at `covered_seq`, the events after the checkpoint are identical
  to the stored ones, the epoch is current, and the size caps are respected. Check 2 of 12.6 (stored events are an unchanged
  prefix) applies to every other write.
- A client whose head is before the checkpoint cannot prove ancestry for the dropped region. It verifies the signature,
  epoch, generation and that the sequence number has not decreased, and the loss of fork detection for that region is a stated
  limit ([sync.md section 10](sync.md#10-growth-and-checkpoints)).
- A served root or compartment-header chain is limited to 256 events. A write that would exceed the limit is rejected until
  the owner appends a checkpoint and compacts the prefix; a compacted chain may begin at the checkpoint and keeps sequence numbers.
- A compartment header is limited to 64 active plus retired recipient slots. A checkpoint may fold and remove retired slots,
  after which they no longer count; folding is not a recipient restoration and does not change the active slot set.

### 14.3 Required negative tests

An item event without an `op_id` or with a wrong length; a checkpoint signed by a collaborator key or with a lower epoch; a
checkpoint whose `covered_head`, `covered_seq` or `slot_set_hash` is wrong; a chain that starts with a non-checkpoint event
that has a non-zero `prev`; a compaction that drops events after the latest checkpoint; and a compaction whose retained
events differ from the stored ones.

> **Superseded in part (2026-12-18, section 15).** Item events no longer form a chain inside one object, so 14.1 and 14.2
> apply as follows: `op_id` becomes `op_ids` in the item event (15.2); checkpoints and compaction apply to the
> **compartment header's owner policy chain and the root only**; the item checks in 14.3 are replaced by 15.7.

## 15. Per-item objects: normative Phase 3 design

**Status: approved design (2026-12-18, [item-objects.md](item-objects.md) D-24 to D-30); nothing here is implemented.**
It replaces the per-compartment record of 11.1 to 11.3 and 12.4 to 12.6 for hosted use and for format version 3. The
rationale, cost and acceptance cases (PI-1 to PI-52) are in item-objects.md. Where this section and an earlier one differ,
this section governs. Version 1 and 2 files remain readable and migrate as in 15.6.

### 15.1 Objects

| Object | Id | Holds | Written by |
|---|---|---|---|
| Root | `root` | As 12.4, except that the manifest lists `{compartment_id, policy_generation}` only, never items | Owner |
| Compartment header | `compartment.<compartment_uuid>` | `compartment_id`, `policy_generation`, `slots`, `retired_slots`, owner wrap, `ladder`, the sealed content (policy statement of 12.4, compartment name and description, `cutover` lists), and the **owner policy chain** | Owner |
| Item | `item.<compartment_uuid>.<item_id>`, `item_id` 16 random bytes as 32 lowercase hex characters | One item event (15.2) | Owner or a collaborator holding an active slot |

The compartment DEK, the slots, the owner wrap and the policy statement are as in 11.1, 11.2 and 12.4, now held in the
header. The owner policy chain contains only owner-signed events: `private_record_created`,
`private_recipient_enrolled`, `private_recipient_revoked`, `private_compartment_renamed`, `rekey_started` (15.3) and
`private_checkpoint` (14.2, which applies to this chain and to the root). Collaborators never write the header. The
compartment name is changed by the owner only (D-1). The JSON of every object is in 15.9.

### 15.2 Item event

```
event = { item_id: 16 B, seq: u64, time: i64, prev: 32 B, policy_generation: u32, owner_epoch: u32,
          base_seq: u64, kind: "put" | "tombstone" | "rekey", op_ids: [16 B] (0 to 32),
          body_sha256: 32 B, nonce: 24 B, ciphertext: bytes, signer_fingerprint: 16 B, signature: 3309 B }
signed bytes = enc("foreversafe/v3/item-event", vault_id, compartment_id, item_id, u64(seq), i64(time), prev,
                   u32(policy_generation), u32(owner_epoch), u64(base_seq), kind, enc(op_ids...),
                   body_sha256, signer_fingerprint)
body_sha256  = SHA-256(nonce || ciphertext)      (SHA-256 of the empty string when both are empty)
signature    = ML-DSA-65, context "foreversafe/v3/audit"
event_hash   = SHA-256(enc(signed bytes, signature))
```

- `seq` is 1 for the first event, with `prev` 32 zero bytes; every later event is `seq` plus one and `prev` is the
  previous `event_hash`. **`seq` is the object's service `version`.** In JSON `seq` is at most 2^53 - 1 (section 2), which
  is the only limit on the number of versions of an item. `base_seq` is the version the author's change was based on and
  is an author's claim (item-objects.md section 5); for a first event it is 0.
- `body_sha256` is a field of the event, so the service can check it against the submitted body without decrypting
  (`body_hash_mismatch`), and the signature then covers the body through it.
- `kind = tombstone` has an empty `nonce` and `ciphertext` and is verified by signature and position alone. A
  **tombstone is carried to a new generation by an owner-signed `kind = rekey` event with an empty body**, which means
  "the tombstone, re-attested"; so after resealing no item of any kind remains at an old generation.
  `kind = rekey` with a body is owner-signed only and reseals the **unchanged** plaintext of a live item under a newer
  DEK. Other kinds are rejected. **Transitions:** a first event is a `put`; an empty `rekey` is valid only after a
  `tombstone` or an empty `rekey`;
  a `rekey` with a body only after a `put` or a `rekey` with a body; a `put` may follow anything. The service checks the
  stored event's kind (`invalid_transition`) and a client checks it when it holds the predecessor; if it cannot, the
  transition is shown as `unverified rekey`.
- **Generation never decreases** along an item's events.
- `op_ids` are the client's operation ids folded into this write; each is 16 random bytes. A repeated id within one
  event is rejected.
- **Ciphertext:** XChaCha20-Poly1305 under the DEK of `policy_generation`, a fresh `crypto/rand` nonce,
  `AAD = enc("foreversafe/v3/item", vault_id, compartment_id, item_id, u64(seq), u32(policy_generation))`. At most
  2 MiB. The plaintext is strict JSON `{version: "3", name, kind, mime, value, created, modified}`, padded to a multiple of
  4 KiB as in section 5 with zeroed padding. Item names are **not unique** (D-26).
- JSON field names, the length rules of section 2 and the strict parser of section 2 apply. A body with an unknown field,
  a wrong length or a `kind` not listed is rejected. Version validation is **per object format**: section 2's "any
  `version` other than `1`" applies to v1 files only; `foreversafe-vault` accepts 1, 2 and 3, and `foreversafe-item` and
  `foreversafe-compartment` accept 3.

### 15.3 Header additions

- **Ladder.** `ladder[g]` is `XChaCha20-Poly1305(DEK_g)` under `DEK_{g+1}` with a fresh nonce and
  `AAD = enc("foreversafe/v3/ladder", vault_id, compartment_id, u32(g))`, for every past generation still needed. A holder
  unwraps the current DEK from its slot and derives earlier ones through the ladder.
- **Cutover list.** `cutover[g] = [(item_id, seq, event_hash, flag)]`, sorted by `item_id`, for every item (tombstones
  included) at the moment of the rotation out of generation `g`; `flag` is `u8` 1 when the owner client had never seen
  the item (`not_previously_seen`), else 0. It is sealed in the header's content and owner-signed:
  `enc("foreversafe/v3/cutover", vault_id, compartment_id, u32(g), u32(owner_epoch), enc(entries...))` where each entry is
  `enc(item_id, u64(seq), event_hash, u8(flag))`, ML-DSA-65, context `foreversafe/v3/policy`, so a forged flag fails the
  signature. The header keeps `cutover[g]` while **any item, live or tombstoned,** is still below generation `g + 1`;
  resealing (15.2) carries tombstones forward, so the commit that completes it may drop `cutover[g]`. Dropping is a
  header write like any other, so it appends a `private_checkpoint` committing the new sealed content. At most **four**
  cutover lists are retained: a fifth rotation is refused (by the owner client, and by the header size limit) until
  earlier resealing has completed.
- **`rekey_started`** is an owner event with payload `enc(u32(from_generation), SHA-256(signed cutover bytes))`.
- **Policy chain events.** Only the owner signs the header chain. The signed bytes are
  `enc("foreversafe/v3/header-event", vault_id, compartment_id, u64(seq), i64(time), prev, type, u32(policy_generation),
  u32(owner_epoch), content_sha256, payload, signer_fingerprint)`, ML-DSA-65, context `foreversafe/v3/audit`, and the
  event hash is `SHA-256(enc(message, signature))`. The type and the vault and compartment ids are signed.
  `content_sha256` is `SHA-256(nonce || ciphertext)` of the sealed content when the event was written, so the latest
  event pins the header's content. `private_record_created` is the first and only the first event, takes no payload and
  starts at generation 1 or above. `private_recipient_enrolled` keeps the generation. `private_compartment_renamed` keeps
  it and takes **no payload** (the name is in the sealed content). `private_checkpoint` (14.2) keeps it and must describe
  the chain before it. **A generation raise is always paired with `rekey_started`**: either `rekey_started` alone raises
  the generation by one and names the generation it leaves, or a `private_recipient_revoked` raises it by one and is
  immediately followed by a `rekey_started` at the same generation, naming the one left. The header's generation, owner
  epoch and sealed content must equal those of the last event; its slots and retired slots must equal the fold of the
  chain, with each key's authorised range (`added_generation <= g < retired_generation`) taken from the events'
  generations.
- A rotation commit is conditional on `expectedChangeSeq` and `expectedEpoch` ([hosted-api.md 7.4](hosted-api.md#74-multi-object-commit)).

### 15.4 Client verification of an item

A client MUST, before showing or writing an item and again after any fetch that changes it:

1. Parse strictly, apply the limits, check that `item_id` and the compartment id match the object id, and check that
   `body_sha256` equals `SHA-256(nonce || ciphertext)` of the body supplied. Do this before trusting anything else, so a
   body substituted under another signer's event is refused.
2. Verify the header by 12.5 steps 1 to 4 (the policy chain now contains only owner events), **and compare its policy
   chain head with the saved head for that compartment** (rollback and fork, as 12.5 step 5; the saved header head is
   persisted separately from item heads). A header below the saved head is refused, so a replayed pre-revocation header
   cannot make a removed key look active. Check `policy_generation` does not exceed the header's.
3. Check the signer was an active slot at `policy_generation` by the slot fold, or is the owner key of `owner_epoch`
   (`rekey` needs the owner), and verify the signature. Owner-signed **new heads** obey 13.3; a previously verified
   event is not re-judged by the epoch rule; a new head signed at an older owner epoch is accepted only if a retained
   cutover entry lists it or it is an ancestor of one.
4. **Cutover.** If the header's generation exceeds the event's, the event is valid only if a retained `cutover[g]` lists
   its `(item_id, seq, event_hash)`, or it is an ancestor of a listed entry, **or an ancestor, proved by the `prev`
   links, of an owner-signed `rekey` that is itself valid at the header's current generation**. Only the owner vouches
   for history this way: an ancestor of a collaborator's current-generation event does not count, so an active
   collaborator cannot launder an event signed by a removed key. The last case lets a client verify old events after the
   cutover list has been dropped. A *new* event at an older generation that is none of these is refused.
5. Compare with the saved head: the same `seq` with a different hash is a **fork**; a lower `seq` is a **rollback**;
   `seq` plus one with `prev` equal to the head hash **extends**. A larger jump is never accepted on signatures alone:
   the client proves every link by fetching intermediate versions; if they are unavailable the item is `unverified jump`
   until acknowledged or covered by a cutover.
6. If the event has a body, decrypt it with the DEK of the event's generation (via the ladder) and check the AAD. A
   tombstone, and a `rekey` with an empty body, have nothing to decrypt and are verified by steps 1 to 5. A `rekey` with
   a body must decrypt to the **same plaintext** as its predecessor, which the client checks when it can read the
   predecessor; if it cannot, the transition is marked `unverified rekey` and is **not** treated as a silent resealing
   for notices (item-objects.md section 5). Persist the new head, then show the item.

### 15.5 Service checks on an item write

Under the compartment lock and after authorisation (D-16), using public data only: strict body, limits and ids;
`seq` equals the stored `seq` plus one and `prev` equals the stored `event_hash` (`seq` 1 and a zero `prev` for a
create); `If-Match` equals the stored version; `policy_generation` equals the header's, else `stale_policy`; the
signer is an active slot of the header or the current owner key; `rekey` and header writes are owner-signed; the
signature verifies; the event's `body_sha256` equals `SHA-256(nonce || ciphertext)` of the submitted body (so a changed
nonce or ciphertext is `body_hash_mismatch`) and tombstones and empty `rekey` events carry no body; the event's kind
is a valid transition from the stored event's kind (15.2, `invalid_transition`). A header write that raises the
generation is accepted only through `commitV1` with both `expectedChangeSeq` and `expectedEpoch`
(`use_commit`, `precondition_missing`). The full mapping to
responses is [hosted-api.md section 6](hosted-api.md#6-service-side-checks-mapped-to-responses). The service never decrypts,
unwraps, derives or holds a key.

### 15.6 `.fsv` layout, migration and import

- A version 3 `.fsv` is the root plus, per compartment, its header and `items[]` holding the **latest event** of each item
  (tombstones included); the JSON is in 15.9. It is verified by the same code as a hosted client. A backup may add
  earlier events as an owner-only archive that is not importable as history. The 64 MiB file limit of section 2 applies to
  v1 and v2 only; a v3 file is limited to 512 MiB (*assumption*, to be confirmed by TASK-083 against browser memory). An
  export larger than that is written as **bounded parts**: the root and headers in the first part and the items in
  further parts, each at most 512 MiB and each carrying `"part": {"index": n, "count": m, "watermark": "...",
  "first_part_sha256": "<32 B>"}` with the same `vault_id` and watermark. A verifier or importer requires every part,
  checks the watermark and digest match, and verifies the assembled whole; a missing or mismatched part is an error.
- **Migration from 1, 1.1, 2 and the draft 3:** after owner unlock each private record is split into item events at `seq` 1
  signed by the owner with a random `op_id`; per-item authorship from the old record chain is not carried over; the old
  compartment chain is kept in the header as `legacy_chain` with the limits recorded under TASK-073 and TASK-077; a failed
  migration leaves the stored bytes unchanged (11.4).
  As implemented (`MigrateToItemLayout`): flat v1 content first becomes the open `personal` compartment; each private
  record keeps its compartment id, its recipients (same slot indices and fingerprints, names taken from a signed policy
  or `slot-<n>`), its retired slots and its items (same ids, names, kinds, MIME types, values and created and modified
  times) in a new header and `seq` 1 events. Retired slots are re-enrolled and revoked in order before the items are
  written, so the new header carries the same recipients and the same retired indices; the DEK is new, so a retired
  recipient gains nothing. The generation follows the revocations replayed (1 plus one per retired slot), not the old
  record's counter, and the root manifest is updated to match. The old chain is kept verbatim in `legacy_chain`, trimmed
  to its newest 65,536 events if longer. A private compartment's name moves from the root content to its header. Each
  step is staged on a copy; the new vault replaces the old only after it verifies, reopens and every compartment reads
  back equal to its record. Item authorship and times of the old chain are not carried over (the events are signed by
  the owner at the migration time); a vault already in the item layout is left unchanged.
- **Import to a hosted vault** always creates a **fresh identity**: a new `vault_id` and new compartment ids, a new header
  (new DEK, generation 1, no ladder or cutover, the current owner epoch) and items at `seq` 1 keeping their `item_id`. Ids
  are never reused, even if the service has no object under them, because devices may still hold heads for the old ones
  and a restart at `seq` 1 would look like a fork or rollback. History, sequence numbers and saved heads are not
  preserved. Putting a vault back under the same id after data loss is a service restore (hosted-api.md 11.2).
- **Export** is taken at a watermark over **everything it reads**: the owner client records the versions of the root and
  every header and the `(restore_epoch, change_seq)` of each compartment, fetches the changed objects, then re-reads those
  versions and the feed from the watermark, and repeats until nothing has changed, so an export never mixes the states
  before and after a rotation or another multi-object commit.

### 15.7 Required vectors and negative tests

Deterministic vectors with fixed randomness, vault, compartment and item ids and timestamps pin the bytes of: an item
event for each kind, a header with a ladder entry and a cutover list, and the signed messages. Negative tests cover
(each with the PI case that states it in item-objects.md): a changed type, kind, `seq`, `prev`, generation, epoch, `base_seq`,
`op_ids`, nonce or ciphertext (PI-28); a collaborator-signed `rekey` or header write; a signer that is retired or not yet
enrolled; a successor at an old generation outside the cutover (PI-18); a multi-version jump with and without
intermediate versions (PI-22, PI-29, PI-35); a fork and a rollback; an item replayed under another `seq`, item id,
compartment, generation or vault (AAD); tombstone rules and tombstone-to-live transitions (PI-27, PI-37); overlapping
rotations (PI-30); an old-epoch owner event (PI-31); a changed cutover entry or a forged `not_previously_seen`; a
generation that decreases along a chain; duplicate and oversize `op_ids`; unknown fields and bad lengths; and v1, v2 and
draft v3 migration, including failed and repeated migration.

### 15.8 What this supersedes

| Section | Status |
|---|---|
| 11.1 to 11.3 (record, wrap, chain and scoped writes) | Replaced for v3 by 15.1 to 15.4. The key hierarchy, the owner wrap and the slot rules stay |
| 12.4 (object model) | Replaced by 15.1. The policy statement and the public slot authority stay, in the header |
| 12.5 (verification of a fetched record) | Header steps 1 to 4 stay; steps 5 and 6 are replaced by 15.4 |
| 12.6 (versions and service checks) | Replaced by 15.5. Versions, idempotency, multi-object commit and delete stay, as amended in hosted-api.md |
| 12.9 (import and export) | Replaced by 15.6 |
| 12.11 | P-1, P-3, P-4 (unchanged), P-7, P-18 and P-20 are restated for items as PI-2, PI-12, PI-9, PI-10 and PI-28 |
| 14.1, 14.2, 14.3 | Applied to the header policy chain and the root only; item checks replaced by 15.7 |

### 15.9 JSON encodings

All the rules of section 2 apply (base64url without padding, integers within 0..2^53-1, strict parsing, no unknown
fields). A UUID or 128-bit id is carried as its 16 bytes in base64url; in an object id in an API path it is the lowercase
UUID text or 32 lowercase hex characters, and the two forms must denote the same bytes. In every `enc(...)` the id is the
16 raw bytes and the `kind` is its UTF-8 text.

**Item object** (the body of `item.<c>.<i>`):

```json
{ "format": "foreversafe-item", "version": 3,
  "vault_id": "<16 B>", "compartment_id": "<16 B>", "item_id": "<16 B>",
  "seq": 5, "time": 1796999999, "prev": "<32 B>", "policy_generation": 2, "owner_epoch": 0,
  "base_seq": 3, "kind": "put", "op_ids": ["<16 B>"],
  "body_sha256": "<32 B>", "nonce": "<24 B, empty for tombstone and empty rekey>",
  "ciphertext": "<padded plaintext + 16 B tag, empty for tombstone and empty rekey>",
  "signer_fingerprint": "<16 B>", "signature": "<3309 B>" }
```

**Compartment header** (the body of `compartment.<c>`):

```json
{ "format": "foreversafe-compartment", "version": 3,
  "vault_id": "<16 B>", "compartment_id": "<16 B>", "policy_generation": 2, "owner_epoch": 0,
  "slots": [], "retired_slots": [], "owner_wrap": {},
  "ladder": [ { "generation": 1, "nonce": "<24 B>", "ciphertext": "<32 B + 16 B tag>" } ],
  "content": { "nonce": "<24 B>", "ciphertext": "<padded sealed content + 16 B tag>" },
  "audit": [],
  "legacy_chain": [] }
```

`slots`, `retired_slots` and `owner_wrap` are the objects of 11.2 and 12.4. `audit` is the owner policy chain, with the
event message of 15.3 and the event types of 15.1. `legacy_chain` is present only in a migrated header: the old
compartment chain of the v1, v2 or draft v3 record, kept verbatim and verified only under the legacy rules (it
authenticates nothing under v3 and the service never reads it). The sealed content is strict JSON
`{"version": "3", "name", "description", "policy": <12.4>, "cutovers": [ { "generation": g, "owner_epoch": e,
"entries": [ { "item_id", "seq", "event_hash", "flag" } ], "signature": "<3309 B>" } ] }`, padded to 4 KiB, sealed
under the current DEK with `AAD = enc("foreversafe/v3/header", vault_id, compartment_id, u32(policy_generation))`. The
service never needs the cutover lists: it enforces the generation of each write from `policy_generation` and the slot
state it folds from the public chain, so sealing them is not circular. Clients verify the cutover signature of 15.3.

**Version 3 `.fsv`:**

```json
{ "format": "foreversafe-vault", "version": 3, "vault_id": "<16 B>", "created": 1796999999,
  "owner": {}, "recovery": {}, "content": {}, "audit": [],
  "compartments": [ { "header": {}, "items": [] } ] }
```

with `owner`, `recovery`, `content` (carrying the manifest of 15.1) and `audit` as in sections 4 and 12.4. Vectors for
every object above are pinned by TASK-081 and TASK-083.

Item names in the item layout are not unique. Clients may display duplicate names but MUST identify items by their
random item ID and compartment ID, and MUST warn the user before an action when duplicate names make name-only
selection ambiguous.
