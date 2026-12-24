# Wasm client API

`cmd/foreversafe-wasm` compiles the vault operations to `globalThis.foreversafe`. All cryptography runs inside the
module. Build and test:

```
GOOS=js GOARCH=wasm go build -o foreversafe.wasm ./cmd/foreversafe-wasm
go test ./cmd/foreversafe-wasm          # runs the module under Node (needs node on PATH)
```

The module is about 6.4 MB (1.8 MB gzipped). Load it with Go's `wasm_exec.js` (`$(go env GOROOT)/lib/wasm/wasm_exec.js`):

```js
const go = new Go();
globalThis.onForeverSafeReady = () => { /* globalThis.foreversafe is usable */ };
const { instance } = await WebAssembly.instantiateStreaming(fetch("foreversafe.wasm"), go.importObject);
go.run(instance); // does not return
```

The web client does not load the module this way. Its Worker (`web/worker.js`) waits for an `init` message carrying
the SHA-256 that `foreversafe.wasm` must have (pinned in `index.html`, see [server.md](./server.md#page-integrity)),
hashes the downloaded bytes, refuses to run on a mismatch and instantiates exactly the bytes it hashed.

## Conventions

- Every function takes one options object and returns an object: `{ ok: true, ... }` or
  `{ ok: false, code, error }`. Nothing is thrown.
- Binary values (vault files, key files, requests, shares, document bytes) are `Uint8Array`. Passphrases and item values
  may be a `string` or a `Uint8Array`. Public keys are unpadded base64url strings. Fingerprints are lowercase hex.
- A call runs to completion on the calling thread. Argon2id (64 MiB) costs a few hundred milliseconds, so load the
  module in a Web Worker and talk to it with `postMessage`.
- Operations that change a vault return its new bytes in `vault`. **The caller persists them**; the module keeps no
  vault on disk. Offer a backup after every change (decision Q-13).
- Optional `now` (Unix seconds) overrides the clock, for tests.
- `session` and `offer` are opaque numeric handles. Call `lock` or `closeShare` when done; this zeroises secrets
  on a best-effort basis.

## Functions

| Function | Options | Result |
|---|---|---|
| `version()` | | `formatVersion`, `kem`, `signature`, `aead`, `kdf`, `minPassphrase` |
| `generateContactKey` | `passphrase` | `keyFile`, `publicKey`, `fingerprint` |
| `generateCompartmentKey` | `passphrase` | `keyFile`, `kemPublic`, `sigPublic`, `fingerprint` |
| `fingerprint` | `publicKey` (pasted text) | `fingerprint`; `invalid_input` if it is not an ML-KEM-768 public key |
| `createVault` | `threshold`, `contacts: [{label, publicKey}]`, `passphrase`, `now?` | `vault`, `ownerKeyFile`, `session`, `policy`, `contacts`, `items`, `compartments` |
| `unlock` | `vault`, `keyFile`, `passphrase`, `now?` | `session`, `policy`, `contacts`, `items`, `compartments`, `itemLayout`, `migrated`, and `vault` when migrated |
| `lock` | `session` | |
| `listItems` | `session` | `items: [{id, compartmentId, name, kind, mime, modified}]` |
| `getItem` | `session`, `name`, `compartmentId?` | `kind`, `mime`, `data`, and `text` for non-documents |
| `putItem` | `session`, `name`, `value`, `compartmentId?`, `kind?` (`password`), `mime?`, `replace?`, `now?` | `vault`, `items` |
| `removeItem` | `session`, `name`, `compartmentId?`, `now?` | `vault`, `items` |
| `renameItem` | `session`, `oldName`, `newName`, `compartmentId?`, `now?` | `vault`, `items` |
| `createCompartment` | `session`, `name`, `description?`, `private?`, `now?` | `vault`, `compartments`, `items`, `policy`, `contacts` |
| `renameCompartment` | `session`, `compartmentId`, `name`, `now?` | `vault`, `compartments`, `items`, `policy`, `contacts` |
| `moveItem` | `session`, `name`, `fromCompartmentId`, `toCompartmentId`, `now?` | `vault`, `items` |
| `listPrivateRecipients` | `session`, `compartmentId` | `recipients`, `policy` |
| `addPrivateRecipient` | `session`, `compartmentId`, `kemPublic`, `sigPublic`, `now?` | `vault`, `added` |
| `revokePrivateRecipient` | `session`, `compartmentId`, `slotIndex`, `policy`, `now?` | `vault` |
| `unlockScoped` | `vault`, `keyFile`, `passphrase`, `compartmentId`, `slotIndex`, `now?` | `session`, `compartment`, `items` |
| `lockScoped` | `session` | |
| `listScopedItems` | `session` | `items` |
| `getScopedItem` | `session`, `name` | `kind`, `mime`, `data`, and `text` for non-documents |
| `putScopedItem` | `session`, `name`, `value`, `kind?`, `mime?`, `replace?`, `now?` | `vault` |
| `removeScopedItem` | `session`, `name`, `now?` | `vault` |
| `rotateVault` | `session`, `removed: [label]`, `threshold?`, `now?` | `vault`, `policy`, `contacts`, `items` |
| `listContacts` | `session` | `policy`, `contacts: [{index, label, fingerprint}]` |
| `addContact` | `session`, `label`, `publicKey`, `threshold?`, `now?` | `vault`, `policy`, `contacts`, `added` |
| `configureRecovery` | `session`, `contacts: [{label, publicKey}]`, `threshold`, `now?` | `vault`, `policy`, `contacts`; only for a vault without recovery contacts |
| `vaultBytes` | `session` | `vault` |
| `listAuditHistory` | `session` | `events` with root event sequence, time and type, plus encrypted-content metadata when recorded; never item values |
| `verifyVault` | `vault`, `seenSeq?` and `seenHead?` (a head accepted before) | `vaultId`, `policy`, `events`, `head`, `headSeq`, `unproven`, `history` |
| `recoveryRequest` | `vault`, `passphrase`, `now?` | `request`, `keyFile`, `fingerprint`, `vaultId`, `policy` |
| `openShare` | `vault`, `keyFile`, `passphrase`, `request` | `offer`, `details: {vaultId, index, policy, requestFingerprint}` |
| `releaseShare` | `offer` | `share` |
| `closeShare` | `offer` | |
| `recover` | `vault`, `request`, `keyFile`, `keyPassphrase`, `shares: [Uint8Array]`, `newPassphrase`, `now?` | `vault`, `ownerKeyFile`, `session`, `usable`, `returned`, `policy`, `contacts`, `items`, `compartments`, `migrated` |

`policy` is `{threshold, total, shareSet}`. Create an owner-only vault with `threshold: 0, contacts: []`;
recovery requests fail with `no_recovery` until at least two contacts are configured together. Older app versions
cannot read this policy. `verifyVault` needs no key. The chain alone cannot reveal a rollback to an
older complete copy, so the page remembers the highest `headSeq` and `head` per `vaultId` and passes them back as
`seenSeq` and `seenHead`; `history` is then `new` (nothing seen), `same`, `extends`, `rollback` (shorter than what was
seen) or `fork` (a different event where the seen head was). It is never an error: the page decides what to do (T-13).

A contact **must** show `details` to a human and get an out-of-band confirmation before calling `releaseShare`.
`recover` writes a new vault and owner key file and leaves the original untouched.

`compartments` entries contain `id`, `name`, `description` and `created` (Unix seconds). If `unlock` reports
`migrated: true`, its returned `vault` must be saved using the same history checks as other writes; the original
bytes are not modified. Always pass `compartmentId` to item operations when names may be duplicated. Name-only
reads and mutations reject ambiguous names; a name-only add targets the first compartment and retains the old
vault-wide duplicate check. Item names in v3 are not required to be unique; this API must warn and disambiguate
duplicates when item editing is available. `itemLayout: true` means the local browser/Wasm/CLI item operations are
not yet supported and item mutations return `item_layout_unsupported`.

## Error codes

`wrong_passphrase`, `wrong_owner`, `item_not_found`, `item_exists`, `ambiguous_item`, `compartment_not_found`,
`compartment_exists`, `invalid_item`, `insufficient_shares`,
`recovery_failed`, `no_recovery`, `not_a_contact`, `request_mismatch`, `bad_recovery_file`, `bad_file` (not a vault or key file),
`verification_failed` (tampering or inconsistency), `too_large`, `invalid_input` (missing or mistyped option, unknown
handle, short passphrase), `internal`. A failed `recover` also returns `usable` and `returned`.
