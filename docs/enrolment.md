# Hosted enrolment, key loss and recovery: draft design

**Status: a design for TASK-049, approved 2026-12-17 (section 13). Nothing here is implemented.** It builds on [authorization.md](authorization.md), [format.md section 12](format.md#12-hosted-storage-and-synchronisation-draft-design-phase-3)
and [threat-model.md section 7](threat-model.md#7-phase-3-hosted-deployment-threat-model).

Decisions already taken: the vault owner owns the vault and administers sharing (D-1); keys are per compartment and users
move or share key files themselves, with no device registry (D-3); every key has a required name shown in audit history
(D-3); the organisation is responsible for the owner key and there is no administrator recovery (D-5); private-key files
and passphrases never reach the service.

## 1. The problem in one table

The service cannot be the root of trust for keys, because it is the party that would profit from substituting one.
These are the places where a key or an identity is accepted on someone's word:

| Point | Who accepts | What an attacker wants | Control in this design |
|---|---|---|---|
| A collaborator's public key reaches the owner | Owner | Their own key wrapped in a slot | Owner re-enters a check code received through a different channel (4.1, step 4) |
| The owner's key reaches a collaborator | Collaborator | A fake owner who can sign policy | Collaborator re-enters a check code for the owner's fingerprint (4.1, step 8) |
| An owner key changes after recovery | Collaborators | Old or stolen owner key stays trusted | Epochs, confirmation, and rejection of old-epoch events (8.3) |
| A name is attached to a key | Anyone reading audit history | Blame or hide behind a name | Owner-chosen, owner-signed, immutable, shown with a fingerprint suffix (5) |
| A recovery request arrives | Contact | Shares for an attacker's key | Unchanged out-of-band check (T-10); not relayed through the service (9) |

No technology replaces checking that the person is who they say they are. This design makes the check unavoidable
and puts its result in signed data; it does not make a careless check safe.

## 2. Fingerprints a person compares

Two fingerprints exist already, and a third is used in events. People compare only the first two.

| Name | Definition | Where shown |
|---|---|---|
| Key fingerprint | SHA-256 of `enc(kem_public, sig_public)`, all 256 bits, shown as 8 groups of 8 hex characters | Printed by key generation (`generateCompartmentKey`); recomputed by the owner from the request's public keys |
| Owner fingerprint | SHA-256 of `enc("foreversafe/v2/owner", owner_sig_public)`, all 256 bits, same display | Shown to the owner at creation and in every access bundle |
| Slot and event fingerprint | 16 bytes, bound to the vault and compartment (`CompartmentFingerprint`) or the first 16 bytes of the owner fingerprint | Inside files; shown only as the 8-hex suffix next to a key name (5) |

A **check code** is the last 12 hex characters of a fingerprint. The person who owns the key reads it out through a
channel that differs from the one that carried the file.

## 3. Principles

1. The receiver always **recomputes** a fingerprint from the key material it holds. It never displays one the sender
   supplied.
2. A check code is **typed in**, not clicked through. A mismatch refuses the step.
3. Requests and bundles are signed so that damage in transit is detected, but the signature only proves the sender
   holds the key in the message. Authenticity of that key comes from the check code.
4. The service may carry these messages and sees nothing it can act on. Manual exchange of files or text always
   works. In the first release exchange is manual only (D-20).

## 4. Enrolling a collaborator

The relationship (the service-side permission) and the key (the cryptographic access) are separate owner actions that the
UI presents as one flow and warns are independent (authorization.md 6).

### 4.1 Steps

1. **Collaborator generates a key.** The client creates a compartment key file protected by a passphrase and shows
   its key fingerprint. It exports an **enrolment request** (section 12): the two public keys, a proposed key name, a time,
   and a signature by the signing key. The signature proves the collaborator holds the signing private key and stops
   someone enrolling a public key they cannot use.
2. **Collaborator sends the request** to the owner by any channel.
3. **Collaborator sends a check code** (last 12 hex characters of the key fingerprint) through a different channel.
4. **Owner imports the request.** The client parses it strictly, verifies the signature, recomputes the key fingerprint
   from the public keys in the request and shows the proposed name, the fingerprint in groups, and the active keys of
   the chosen compartment. The owner must **type the check code**; a mismatch refuses the enrolment (E-2). The owner confirms
   that the code arrived through a different channel from the request; the client cannot check this (E-3).
5. **Owner chooses the name** (rules in 5) and confirms. The client unwraps the DEK, adds the slot, appends the owner-signed
   `private_recipient_enrolled` event, re-signs the policy statement with the new key and name, and commits the record
   with a version check (format.md 12.4, 12.6).
6. **Owner adds the relationship** for the collaborator's account, found by exact email or handle, with step-up
   (authorization.md 3.5, 4.2). The UI states that nothing verifies that this account holds that key.
7. **Owner exports an access bundle** (section 12): vault id, compartment id, slot index, policy generation, the owner's
   signing keys by epoch, and a signature by the current owner key. The owner reads the owner check code through a
   different channel.
8. **Collaborator imports the bundle.** The client recomputes the owner fingerprint, requires the **owner check code
   to be typed**, verifies the signature, and only then **pins** the owner key history, vault id and compartment. It opens
   the compartment through its own slot and runs the verification of format.md 12.5, which now has a trusted owner key.

### 4.2 What each step prevents

| Step | Prevents |
|---|---|
| Signature on the request (1) | A public key enrolled by someone who cannot use it |
| Check code on the request (4) | The service, a relay or a spoofed message replacing the key (HT-2, T-11) |
| Owner-signed enrolment event and statement (5) | A slot added by anyone but the owner (format.md C-1) |
| Check code on the bundle (8) | A fake owner key supplied through the same channel as the bundle |
| Signature on the bundle (8) | Altered vault id, compartment id or slot index once the owner key is confirmed |

### 4.3 What the service learns

The relationship and the new record version. It sees no request, no bundle, no check code and no name.

### 4.4 Reusing one key file

A key file can be enrolled in several compartments or vaults. The public keys inside each slot are plaintext, so the
service and every collaborator in those places can see that the same key holder is in all of them. One key file per
compartment is recommended; the UI says so (HT-32).

### 4.5 Collaborator on a new device

The collaborator needs the key file (copied by them, D-3) and the owner's check code again. They can export their pinned
bundle from the first device and import it on the second, where the check code is still typed in. Without a pin the
client shows the record as unverified and writes nothing (format.md 12.5).

## 5. Key names

- Required. 1 to 64 characters from letters, digits, space and `. _ -`, normalised to Unicode NFC, trimmed, with no
  control characters.
- Unique, ignoring case, among all keys of the compartment, **active and retired**. `owner` is reserved.
- Chosen or edited by the owner at enrolment, from the collaborator's proposal. Signed by the owner in the policy
  statement and unreadable without the DEK.
- **Immutable.** A wrong name means retiring the key and enrolling again. History is therefore never rewritten.
- Always displayed with the first 8 hex characters of the slot fingerprint, for example `alice-laptop (3fa9c1d2)`, so
  look-alike names are distinguishable.
- Guidance in the UI: person and device, such as `alice-laptop`. A shared key should say so in its name, such as
  `finance-team-shared`, because that makes the audit history honest.

## 6. Adding, losing and removing keys

| Situation | Procedure | Notes |
|---|---|---|
| Same person, new device or second key | Repeat 4.1 for a new key | Separate slot, separate name |
| Key file lost or passphrase forgotten | New key and request as in 4.1; the owner retires the old key | Retirement rotates the DEK automatically (Phase 2). The lost key's name stays reserved |
| Key file stolen | Same, and the owner treats old copies as exposed | The stolen key can read what it already could (HT-29) |
| Person leaves | The owner removes the relationship (authorization.md C4); the compartment is `rotation_pending`; the owner retires the keys that person held, chosen by name | If the owner cannot tell which keys, retiring every collaborator key and re-enrolling those still needed is available |
| Shared key file, one holder must go | Retire the shared key and enrol new keys for those who remain | No individual revocation exists (D-3) |
| Collaborator forgets which key is theirs | The 8-hex suffix and the key fingerprint printed at generation | |

Retiring a key never rewrites older events; they still resolve to the name (format.md 12.4). The old key keeps whatever
it already copied (HT-20).

## 7. Account and key independence

- An account reset or takeover gives no key (HG-6). The effect on enrolment is that an attacker could ask the owner to
  enrol the attacker's key; the check code in 4.1 step 4 is the control.
- A key without a relationship can sign valid events but the service refuses the write (authorization.md 4.1).
- Offboarding an account does not retire any key; the owner is told and does it (authorization.md 3.6).

## 8. Owner key loss, replacement and compromise

### 8.1 Cases

| Case | Outcome |
|---|---|
| Owner key lost, recovery circle configured | Recoverable through `k` contacts (8.2) |
| Owner key lost, no recovery circle | The owner's access, open compartments, contacts and the ability to manage sharing are lost permanently. Private records stay readable and writable by their collaborators, who can export them; nobody can enrol or retire keys (E-13) |
| Owner key and passphrase stolen | Full rotation (8.4) |
| Owner account lost or compromised, key safe | An administrator resets the account. A reset never touches keys, so the vault is unchanged (authorization.md 3.7) |
| Service data lost | Recoverable only from client-held exports (HT-4); owners are told to keep periodic exports |

### 8.2 Recovery in the hosted setting

1. The owner (the *recoverer*) gets the root object through their owner account, or from an offline export.
2. The recoverer creates a recovery request as today and sends it, with a **recovery package** (the root without records,
   which holds the wrapped shares and the owner chain), to each contact out of band (D-11). Contacts need no
   service account.
3. Contacts check the request fingerprint through another channel before releasing a share (T-10, unchanged) and refuse a
   package whose chain does not verify.
4. With `k` shares the recoverer recovers `S`, creates new owner keys and commits the root with an `owner_replaced` event
   (format 13.3) under a version check. `S` is unchanged, so every record's owner wrap stays valid and no record is
   rewritten.
5. The owner key **epoch** rises by one (8.3). The service holds the replacement for a cancellable delay, 24 hours by
   default, and the owner and collaborators are notified; only a signature from the current owner key can cancel it
   ([hosted-api.md 8.5](hosted-api.md#85-owner-key-replacement-d-23), D-23). A recovery after losing the old key therefore
   takes effect after the delay.
6. The recoverer exports a new **access bundle** for every collaborator.

### 8.3 Owner key epochs

Every owner key has an epoch: 0 at creation, +1 on each replacement. This closes the gap that a replaced owner key stays
valid for ever (format.md C-3, C-7).

- Owner-signed events and the policy statement carry the signer's `owner_epoch` inside the signed bytes (format 13.3).
- The service and clients reject a new owner-signed event whose epoch is lower than the vault's current epoch, so a stolen
  old key stops working for new writes as soon as the epoch moves. A later event may not have a lower epoch than an
  earlier one in the same chain.
- A collaborator's pin holds the owner keys by epoch. A bundle for a higher epoch is accepted only after the new
  owner check code is typed in. Until then the client shows a warning, holds back the new owner-signed events, and lets
  the collaborator keep writing under their own key.
- The bundle lists all owner signing keys by epoch, signed by the current key. A collaborator confirms the current
  fingerprint and so trusts that history, which is enough to verify older events and statements. It means a new collaborator
  does not need to meet earlier owners.
- Statements signed in an earlier epoch remain valid for exactly the slot set they describe. Any later change is signed under
  the current epoch.

### 8.4 Full rotation after a compromise

When the old owner key and passphrase may be in an attacker's hands, replacing the owner key is not enough: the
attacker can derive the vault secret and so the owner wrap of every DEK. The owner performs, as one multi-object commit
(format.md 12.6): a new vault secret `S`, new owner keys and epoch +1, a re-split of recovery shares, a new DEK for every
private record resealed and rewrapped to the remaining keys, and new access bundles. This needs an owner operation that
rotates a DEK without retiring a key, which Phase 2 does not have (TASK-056). Old copies and anything already read stay
exposed (T-5, T-8).

## 9. Recovery contacts

Unchanged from the local product: contact keys are exchanged and verified out of band (T-11), and recovery requests are
unauthenticated until an authenticated exchange is designed, so contacts verify the request fingerprint (T-10). In the
hosted setting recovery requests and shares are **not** relayed through the service (D-11): a relay would add a
phishing and denial-of-service surface without removing the out-of-band check. Contacts do not need accounts.

## 10. Irrecoverable and hard-to-recover loss

| Loss | Result |
|---|---|
| Owner key lost and fewer than `k` contacts, or no circle | Owner access, open compartments, contacts and sharing administration gone (8.1) |
| Every key for one private compartment lost and the owner gone | That compartment is gone |
| Collaborator key lost | Not a data loss: the owner re-enrols (section 6) |
| Passphrase forgotten | Equivalent to losing the key file |
| Service data lost with no client export | Data gone for everyone who has no copy |
| An owner leaves holding the only owner key | The organisation's risk, by decision (D-5). The administrator acknowledges each orphaned vault at deprovisioning (authorization.md 3.6) |

## 11. Owner-risk acknowledgement at vault creation (IG-11)

Shown every time a hosted vault is created, and again if the recovery circle is removed. The owner must tick each
statement; nothing is pre-ticked.

1. "I have saved my owner key file and passphrase in at least two separate safe places."
2. "I understand that neither this service nor its administrators can recover this vault if I lose them."
3. *Shown only when no recovery contacts are configured:* "I understand that without recovery contacts, losing my key file
   or passphrase permanently loses my access, my open compartments and my ability to manage sharing."
4. "I understand that my organisation, not the service, is responsible for the processes around this key."

Completing it appends an owner `risk_acknowledged` event with the text version and whether recovery is configured
(format 13.4). The wording is versioned so a change can be re-presented. TASK-065 builds it.

## 12. Messages and format changes

The encodings are in [format.md section 13](format.md#13-enrolment-messages-and-owner-epochs-draft-design-phase-3): the enrolment request, the access bundle,
the `owner_epoch` field and the new `risk_acknowledged` and `owner_replaced` details. They are part of format
version 3 (D-13) and are implemented by TASK-067.

## 13. Decisions

Approved 2026-12-17:

| ID | Decision |
|---|---|
| D-4 | Key authenticity is established by out-of-band check codes typed in by both sides (4.1). A directory or transparency log can be added later without changing the slot format. |
| D-11 | Recovery requests and shares are kept out of band and not relayed through the service (section 9). |
| D-20 | Enrolment requests and access bundles travel as files or text only in the first release; a service inbox is a later convenience. |

## 14. Walk-through cases

Expected results. TASK-055, TASK-056 and TASK-067 turn them into tests.

| ID | Case | Expected |
|---|---|---|
| E-1 | First collaborator, full ceremony | Slot, event and statement created; relationship added; collaborator pins the owner and opens the compartment |
| E-2 | The request's public keys are replaced in transit | The recomputed fingerprint differs from the code the collaborator sent; enrolment refused |
| E-3 | The request and the check code both come from an attacker over the same channel | Accepted. The client cannot detect it. Residual risk (HT-9) stated in the UI and documentation |
| E-4 | The request signature does not verify, or the request has unknown fields | Rejected |
| E-5 | A name that is `owner`, empty, too long, or equal to an existing or retired name ignoring case | Rejected |
| E-6 | A second key for the same person | Separate slot and name; both active |
| E-7 | A lost key is replaced | Old key retired, DEK rotated; the old key cannot open the new record; the old name stays reserved |
| E-8 | A leaver's relationship is removed | Service denies at once; compartment `rotation_pending`; owner retires named keys; flag clears on commit |
| E-9 | A bundle's compartment id or slot index is altered | Bundle signature fails |
| E-10 | The relay swaps the owner key and re-signs the bundle with it | The recomputed owner fingerprint differs from the owner's check code; refused |
| E-11 | A collaborator opens the compartment on a new device with no pin | Shown as unverified; no write until the owner check code is entered |
| E-12 | Owner key lost, recovery succeeds | Epoch +1; the old key's new events are rejected by the service and by confirmed clients; earlier statements still verify; collaborators confirm the new key |
| E-13 | Owner key lost, no circle | Owner access gone; collaborators still read, write and export their records; nobody can change slots |
| E-14 | Owner key and passphrase stolen | Full rotation (8.4) replaces `S`, the owner keys, shares and every DEK; the old key's later events are rejected |
| E-15 | A recovery request is spoofed | Contacts refuse after the out-of-band fingerprint check, as today |
| E-16 | A collaborator never confirms the new owner epoch | Warning shown; new owner-signed events held back; their own writes continue |
| E-17 | A hosted vault is created with no recovery contacts | The extra statement appears and all statements must be ticked; the event records `recovery_configured = false` |
| E-18 | One key file is enrolled in two compartments | Works; the same public keys appear in both slots, as documented |
| E-19 | The owner's account is reset | No key is affected; the vault opens only with the owner's key and passphrase |

## 15. Out of scope for the first release

A service-side enrolment inbox; an organisation-signed key directory or transparency log; ownership transfer; read-only
collaborators (TASK-066); proof of an account holder's possession of a key; automatic acceptance of an owner key change.
