# ForeverSafe threat model, version 1

Scope: the MVP in [phase-1-mvp.md](phases/phase-1-mvp.md): CLI, browser Wasm client, local static server, `.fsv` files in IndexedDB or
on disk. Formats are in [format.md](./format.md). The software is **not audited**. Sections 1 to 6 cover local-only use;
[section 7](#7-phase-3-hosted-deployment-threat-model) adds the planned hosted deployment.

## 1. Model

**Assets**: vault contents (secrets, notes, documents); the vault secret `S`; the owner key file; contacts' key files
and shares; audit integrity; availability of recovery.

**Roles**: the *owner* holds the owner key file and does everything day to day. *Contacts* each hold one share as a
backup. The *static server* only delivers the web app. Whoever collects `k` shares is a *recoverer*.

**Trust model**: one owner key file plus its passphrase opens the vault. The vault file alone opens nothing. Any
`k` contacts together with the file also open it. One contact alone opens nothing.

**Assumptions**: the owner's device is not compromised while the vault is open; the passphrase is strong; the
platform RNG works; client clocks are roughly synchronised; ML-KEM-768, ML-DSA-65, SHA-256, HKDF, Argon2id and
XChaCha20/ChaCha20-Poly1305 are sound; the owner establishes trust with each contact out of band.

**Non-goals**: a compromised endpoint (malware, keyloggers, malicious browser extensions); coercion; hiding that a
vault exists; plausible deniability; protection after the owner key file, passphrase and `k` contacts are all gone.

## 2. Guaranteed properties

| ID | Property | Holds against |
|---|---|---|
| G-1 | Confidentiality of contents | anyone with only the file, including future quantum computers |
| G-2 | `k-1` shares reveal nothing about `S` | information-theoretic (Shamir) |
| G-3 | Detection of any modified content, wrapped share or audit event | holder of the file without keys |
| G-4 | Shares cannot be replayed across vaults, share sets or slots | anyone |
| G-5 | The server never receives `S`, keys, plaintext or shares | static server |
| G-6 | Recovery without the owner key, the server or the network | needs the file and `k` cooperating contacts |

## 3. Threats

Outcome key: **Prevented**, **Detected**, **Mitigated** (reduced, not removed), **Accepted** (documented residual).

| ID | Threat | Outcome | Notes and mitigation |
|---|---|---|---|
| T-1 | Compromised or malicious static server ships altered JS or Wasm | **Mitigated** | The main weakness of any browser client: delivered code sees plaintext. The server binds to loopback and refuses anything else without `-allow-remote`, rejects foreign `Host` headers (DNS rebinding), is read-only and confined to its content root, and sends a strict CSP (no inline script, no `eval`, same-origin only) on every response; it logs a SHA-256 manifest of everything it serves ([server.md](./server.md)). The page pins what it loads ([server.md](./server.md#page-integrity)): subresource integrity on every script, module and stylesheet, and SHA-256 pins that stop the Worker from running an altered `foreversafe.wasm`, `worker.js` or `wasm_exec.js`; a mismatch is shown on the page and nothing runs. The pins live in `index.html`, so they detect a mixed or tampered bundle and let a release be verified against a published hash, but a server that also rewrites `index.html` still defeats them. Also needed: published reproducible builds; the CLI is the high-assurance path. Hosted deployments (later) need signed releases. |
| T-2 | Network observer | **Prevented** (MVP) | No application traffic beyond static assets. Remote hosting must use TLS. |
| T-3 | Thief of the vault file only | **Prevented** | Contents and `S` are encrypted. Visible metadata: `k`, `n`, `share_set`, owner public keys, share fingerprints, approximate size (4 KiB buckets), event count and types, timestamps. Contact names and public keys are encrypted. Harvest-now-decrypt-later is covered by ML-KEM-768 and 256-bit symmetric keys. |
| T-4 | Thief of file and key file, without the passphrase | **Mitigated** | Offline brute force of the passphrase against Argon2id (64 MiB, t=3 by default). Security equals passphrase strength. The browser keeps the key file only if the user opts in per vault after a warning, and can download or forget it at any time. Strong passphrase guidance in UX; parameters can be raised. |
| T-5 | Thief of key file and passphrase | **Accepted** | Full access to that vault. Re-key by re-creating the vault and rotating the stored secrets. |
| T-6 | Owner loses the key file or its passphrase | **Mitigated only with recovery configured** | Recover through `k` contacts using the vault file (G-6). Without configured recovery contacts, or if the vault file or too many shares are also lost, the data is lost permanently. |
| T-7 | One malicious or compromised contact | **Prevented** | One share reveals nothing (G-2). |
| T-8 | `k` colluding or compromised contacts, plus the file | **Accepted / mitigated after rotation** | Full compromise for the old secret if at least `k` old contacts have the old file and shares. Re-splitting does **not** revoke old shares. The owner can use `rotate` to replace `S`, reseal content and reissue fresh shares under a new share set to all contacts except those named for removal; old shares no longer open the new file. Old vault files and anything copied from them remain exposed, so rotation is not a purge of backups. |
| T-9 | A contact returns a wrong or tampered share | **Mitigated** | The content AEAD fails, so a bad set fails safely. The bad share is not identified (no per-share integrity in v1), but the recoverer tries every `k`-subset of the usable shares, so recovery succeeds whenever `k` good shares are among them. With exactly `k` returns one bad contact still blocks recovery until another contact answers. |
| T-10 | Impersonator asks contacts to release shares to the attacker's recovery key | **Mitigated** | Needs `k` contacts to comply. `release-share` shows the vault id, the contact's slot, `k`/`n`, the share set and the request fingerprint and asks for an explicit `yes`; contacts compare the fingerprint with the requester out of band. Requests are unauthenticated until the AKE is designed. A contact also refuses a vault file whose audit chain does not verify. |
| T-11 | Public-key substitution when a contact is enrolled | **Mitigated** | The owner verifies the contact key fingerprint out of band. A substituted key gives the attacker one share only; the real contact holds none. Authenticated enrolment is future work. |
| T-12 | Tampering with the file by someone without keys | **Detected** | Content AEAD, per-share HPKE binding and signed audit chain. A tampered wrapped share causes a recovery failure (T-9), not a leak. |
| T-13 | Rollback to an older, valid copy of the file | **Accepted** | Not detectable from the file alone: an old file with matching content is internally consistent. The browser client remembers the highest `seq` and head hash per vault (surviving deletion of the vault) and refuses a rollback or fork unless the user insists; the CLI does the same per machine: every command that reads a vault compares it with `heads.json` in the user config directory (or `$FOREVERSAFE_STATE`) and refuses an older or diverging copy unless `-accept-rollback` is given, after which that copy is the reference. A machine that has never seen the vault cannot know (first use trusts what it is shown), and a person who copies the vault and the state file together defeats it. Closed properly by external timestamping in phase 2. |
| T-14 | Wholesale replacement of the vault by an attacker-built file | **Mitigated** | It will not open with the owner's key (`owner.kem_public` check). A replacement is only dangerous if the owner is tricked into storing secrets in it. Compare `vault_id` after import. |
| T-15 | Forged or edited audit history | **Detected** | Needs the owner's ML-DSA private key. Without an external timestamp, times are client-supplied. `owner_replaced` events are verifiable only by an `S` holder. |
| T-16 | Browser storage eviction or clearing | **Mitigated** | Persistent storage requested; a backup export is prompted after every change. |
| T-17 | XSS, malicious extension or malware on an unlocked device | **Accepted** (non-goal) | Strict CSP, no third-party code, an auto-lock timeout and best-effort zeroisation reduce the window only. |
| T-18 | Secrets lingering in memory | **Accepted** | Go gives no guaranteed zeroisation (GC copies, Wasm linear memory). Best effort; keys held only while unlocked. |
| T-19 | Weak randomness | **Mitigated** | `crypto/rand` only. Random 192-bit XChaCha nonces and fresh HPKE encapsulations. The RNG is injectable only in tests. |
| T-20 | Side channels in the Shamir implementation | **Mitigated** | GF(2^8) multiplication is branch-free and table-free. Wasm gives limited timing resolution. The code is hand-written and unreviewed. |
| T-21 | Passphrase encoding differences across platforms | **Accepted** | No Unicode normalisation in v1, so the same text typed on two systems may differ. Document and test; consider normalisation in a later version. |
| T-22 | Metadata and traffic analysis of a stored file | **Accepted** | Event count and types and size buckets leak activity patterns. |
| T-23 | Malformed or hostile input to parsers | **Mitigated** | Strict parsing, size limits, no unknown fields, fuzz tests (TASK-009). |
| T-24 | Share replay across vaults, sets or slots | **Prevented** | HPKE `info` binds vault, set, index and policy. |
| T-25 | Downgrade of key-file KDF parameters | **Prevented** | Parameters are in the AAD and have enforced floors. |

## 4. Required mitigations that drive implementation tasks

- TASK-002: HPKE binding tests (T-24), KDF floors (T-25), distinct errors for wrong or tampered shares (T-9),
  `js/wasm` build.
- TASK-003/004: audit verification levels, rollback warning state (T-13), strict parser (T-23).
- TASK-006: contact confirmation screen content (T-10); recovery with no owner key (T-6).
- TASK-011/026: localhost bind, CSP, SRI and pinned Wasm hash (T-1); persist and backup prompts (T-16); auto-lock (T-17).
- TASK-009: fuzzing, zeroisation, README security notice, passphrase guidance.

## 5. Deliberately deferred

- Authenticated key exchange for contact identity and recovery requests (owner-designed; IdP integration when hosted).
- External timestamping and rollback proof (phase 2).
- Per-share integrity (VSS) and per-item encryption. CLI secret rotation excludes removed contacts from the new
  file but cannot revoke access to older copies (T-8); the graphical interface has no dedicated rotation control.
- Hosted, multi-user and network deployments, which add server and account threats modelled in section 7 (design
  requirements only; not implemented).

## 6. Proposed private compartments: additional threats

These are design requirements, not implemented or independently reviewed protections. The v1 guarantees above
continue to describe the current application. See the normative Phase 2 design in
[format.md section 11](format.md#11-private-compartments-normative-phase-2-design) and TASK-038 in
[phase-2-private-compartments.md](phases/phase-2-private-compartments.md).

- A compartment-key holder receives the vault file and may be malicious. Their credential must not reveal `S`,
  another compartment's plaintext or the owner's signing key, nor authorise changes outside their compartment.
  Legitimately disclosed plaintext can always be copied or shared.
- An attacker may replace recipient public keys or impersonate an owner. Bind each recipient's encryption and signing
  keys and verify fingerprints over a trusted out-of-band channel. A first-use client also needs an independently
  authenticated owner identity; a signature under a public key supplied by the same untrusted file is not enough.
- A former holder may retain an old DEK, credential or vault file. Removing a slot alone is insufficient: rotate the
  DEK and reseal before saving. Rotation protects the new record only; old files, data already copied and collusion
  with an authorised holder cannot be revoked.
- An attacker or former holder may replay an old authorised policy or record, or present competing valid edits.
  Persist and compare policy and per-compartment heads, and reject or warn on rollback or forks. No local-only
  mechanism proves freshness on a new device or when trusted history has itself been restored to an older state.
- Owner recovery changes signing keys. Because a compartment-only client cannot check the secret-dependent v1
  recovery proof, the new owner's authority requires an independently verifiable transition or out-of-band
  confirmation. Failing to establish it must not silently grant an attacker authority.
- File structure and audit metadata can expose compartment and recipient counts, UUIDs, ciphertext size buckets,
  event times and correlations. Names, item counts, timestamps and values intended to be private must stay in the
  encrypted record. The final protocol must state and test the actual leakage; size padding cannot hide all activity.

## 7. Phase 3 hosted deployment: threat model

**Status: design requirements only. Nothing in this section is implemented, and no control named here exists yet.**
*Amended 2026-12-18 (TASK-080): hosted storage is per item ([item-objects.md](item-objects.md)); the changed threats
are HT-20 and HT-23, and HT-48 to HT-52 are new.*
It is the input to the hosted design tasks (TASK-047 to TASK-051) and to the gates in
[Phase 3 specification](phases/phase-3-hosted-enterprise-vault.md#phase-3-acceptance-and-security-gates). Sections 1 to 6 keep describing the local-only product. For a
hosted deployment this section supersedes the statements that assume no server traffic (G-5, T-1 and T-2 as written).

Scope chosen for the first hosted release: one organisation, self-hosted; browser and desktop clients; personal vaults
and sharing per private compartment; external identity providers (OIDC) and service-managed accounts; relationship-based
access control (ReBAC); private-key files stay on user-controlled devices; offline editing. The server is meant to
be dumb: it stores and routes encrypted objects and never needs plaintext, `S`, compartment keys (DEKs), private keys
or passphrases.

### 7.1 Three kinds of authority, kept apart

| Authority | Granted by | Proves | Does not give |
|---|---|---|---|
| Authentication | IdP assertion or service-managed credential | Who is calling the API | Any right to an object, or any key |
| Authorisation (ReBAC) | Relationship state held by the service | Whether the service will accept or return an object | Cryptographic access; the service can be wrong or malicious |
| Cryptographic access | A private key the user holds, a slot wrapped to its public key, and a policy the owner signed | Ability to decrypt and to produce valid writes | Any right to the service's storage |

Consequences that the design must preserve: revoking an account or relationship stops future service access but not
anything already copied; adding a relationship cannot by itself grant a key; a slot cannot be created by anything but
an owner-signed policy; and no service credential derives or stands in for a vault credential.

### 7.2 What the Phase 2 format means for a hosted service

These are findings from reading [format.md section 11](format.md#11-private-compartments-normative-phase-2-design) and
the current code against the hosted goals. They are constraints, not yet decisions.

- **F-1 A vault is one object.** A recipient of a compartment key is given the whole `.fsv`. That includes every other
  record's ciphertext, every slot's public keys and fingerprints, the owner and recovery wraps, `k`/`n` and the audit
  chain. API authorisation cannot hide what the object already contains, and a stream of whole-file writes cannot be
  checked for scope by a server that treats it as opaque. Compartment isolation at the service needs either per-record
  objects or server-verifiable authorisation of each write (public keys and signatures are not secret). TASK-047.
- **F-2 Scoped writes are enforced only by verifying clients.** Section 11.3 has each writer verify slot membership,
  generations and chains. A malicious collaborator can still submit a file that honest clients reject, which is a
  denial of service the server cannot filter unless it verifies too.
- **F-3 Only the vault owner changes policy.** Adding or removing a recipient, rotating a DEK and changing mode need
  the owner's signing key and `S`. A compartment holder cannot add members or revoke anyone. Decided (D-1): this
  stays; the owner owns the whole vault and administers all sharing.
- **F-4 Keys are per compartment, not per person or device.** A compartment key file is a separate credential with its
  own passphrase. A user in several shared compartments, on several devices, would hold many key files. No account
  or device identity appears in a slot; the reserved `identity` field is unused. Decided (D-3): this stays, and
  moving or sharing key files is the user's responsibility (HT-31, HT-32).
- **F-5 Authority is rooted in the file itself.** Slots are authenticated against an owner-signed policy and a
  fingerprint verified out of band; a first-use client has no trusted owner identity. The hosted directory therefore
  must not become the silent root of that trust. Decision D-4.
- **F-6 Freshness is local.** Heads live in IndexedDB or `heads.json`. A new device, a cleared profile, or a restored
  backup has none, and section 11.3 states no local mechanism proves freshness. Multi-device sync of heads is not
  provided. Decision D-6.
- **F-7 Recovery is not verifiable by scoped clients.** A compartment-only client cannot check the v1 owner-recovery
  proof and needs cached authority or out-of-band confirmation. Every new device is in that position.
- **F-8 Storage assumes one writer at a time.** `Storage.Update` is an exclusive read-modify-write with a file lock and
  an up-to-64 MiB object. Remote storage needs version preconditions, idempotency and size and quota limits.
- **F-9 The web server and browser tests assume no application traffic.** The CSP is `connect-src 'self'` and the tests
  check that only body-less GETs for static files occur; a test checks the server imports no vault code. A hosted
  API breaks the first two assumptions and the third must be restated for the hosted server. The page pins and
  CSP do not defend against an operator who replaces the page (T-1).
- **F-10 Existing visible metadata reaches collaborators.** Compartment UUIDs, mode, slot counts, fingerprints,
  ciphertext buckets, generations and audit event types and times are plaintext in the object. Names, counts and
  contents are not. Hosted storage adds account identifiers, the relationship graph, access times and IP addresses.
- **F-11 The Phase 2 code does not yet deliver some of what section 11 describes.** Reading it for TASK-047 found that
  the slot set and the set of private records are not owner-signed, retired signers are accepted for any generation,
  record generation does not change on writes, scoped unlock does not verify, and scoped writes are whole-file. They
  are C-1 to C-7 in [format.md section 12.2](format.md#122-findings-from-the-phase-2-code) with the hosted design
  that answers each.

### 7.3 Assets

| Asset | Where it must exist | Must never reach the service |
|---|---|---|
| Plaintext items and names (open and private) | Client memory while unlocked | Yes |
| Vault secret `S`, owner private keys, compartment DEKs, compartment private keys | Client memory; key files on user devices | Yes |
| Key files and passphrases | User devices; user's head | Yes (including encrypted backup of a key file, by decision) |
| Ciphertext objects, wrapped slots, public keys, fingerprints | Service and clients | No: stored by the service |
| Owner-signed policy, vault and compartment audit chains, trusted heads | Clients (authoritative); service (copy) | No |
| Relationship graph and role assignments | Service | No (this is service state, and metadata) |
| Identity records, sessions, service-managed credentials | Service and IdP | No, but never used as vault credentials |
| Access, security and operational logs | Service | No: must not contain secrets or tokens |
| Offline pending queue and local cache | User devices | Not applicable |
| Client releases, release signing keys, build provenance | Release pipeline, users' devices | No |
| Backups of service state | Operator | No: encrypted objects and metadata only |

### 7.4 Actors and trust

| Actor | Trusted for | Not trusted for |
|---|---|---|
| Vault owner | Their vault, all its compartments, policy | Nothing beyond their own vault |
| Compartment collaborator | Their compartment's contents | Other compartments; policy; what they do with plaintext |
| Former collaborator | Nothing | Old copies, DEKs and plaintext they already hold are theirs |
| Tenant or relationship administrator | Managing relationships within policy | Reading content, creating slots, bypassing the owner |
| Service operator and host staff | Running the service | Content, keys, rewriting history, silent restore of old state |
| The service software | Storing and returning bytes; authentication; authorisation | Confidentiality of any browser session; freshness; key directory |
| Identity provider and its administrators | Authenticating users | Key binding; vault access; stability of identifiers |
| Delivery channel (web origin, CDN, desktop updater, build pipeline) | Delivering the exact intended client | Nothing the user cannot verify; in a browser it is the service itself |
| Recovery contact | One share | Anything alone (unchanged from v1) |
| User's device and OS | Protecting memory and key files in use | Not defended (non-goal, T-17) |
| Network | Nothing | Confidentiality, integrity, availability |

### 7.5 Trust boundaries

```
 USER DEVICE (trusted for         SERVICE SIDE (untrusted for secrets)
 secrets)
+---------------------+  B1 code  +---------------------------+
| Wasm vault code     |<----------| Web origin, release store |
| key files, passphr. |           +---------------------------+
| plaintext, queue    |  B2 TLS   +---------------------------+
|                     |---------->| API: authn, ReBAC, opaque |
+---------------------+           | objects, audit, logs      |
   ^                              +-----------+---------------+
   | B5 out of band:                          | B3 DB, backups,
   | fingerprints, key files,                 |    operators
   | recovery shares                          | B4 OIDC
   v                              +-----------+---------------+
 other users' devices             | Identity provider         |
                                  +---------------------------+
```

- **B1 client code delivery** is the weakest boundary: whoever controls it controls the client. For a browser that is
  the operator of the service. Encryption does not protect against it.
- **B2 API** carries only opaque objects, public keys and relationship requests.
- **B3 service storage** is untrusted for secrets and for freshness; trusted only to keep bytes if it behaves.
- **B4 identity** asserts a subject; it is never an input to a key.
- **B5 out of band** is where key authenticity is currently established (T-11) and stays so until a trust anchor is
  chosen (D-4).

### 7.6 Intended guarantees and where they stop

Each guarantee below is a requirement. It names the adversary it holds against and the one it does not, so that
it cannot be quoted without its limit.

| ID | Required property | Holds against | Does not hold against |
|---|---|---|---|
| HG-1 | The service never receives or stores plaintext, `S`, DEKs, private keys, key files or passphrases | Honest-but-curious service, database or backup readers, log readers, network observers, with an unmodified client | A service that controls the delivered client (browser sessions, or a compromised desktop update channel); compromised endpoints |
| HG-2 | A principal without an authorising relationship cannot obtain an object through the API | Unauthenticated callers, other tenants, non-members | A malicious service; anyone who already holds the object (F-1). Authorisation is defence in depth, not the confidentiality mechanism |
| HG-3 | Tampering with ciphertext, wraps, policy or history is detected by verifying clients | Service, network and collaborator modification | Withholding, deletion and delay (availability) |
| HG-4 | Rollback and forks are detected against history the client has already accepted | Service replaying an older valid state to a returning client | First use, a new or cleared device, restored backups, and a service showing different valid histories to disjoint users |
| HG-5 | Content sealed after a completed rotation is unreadable by a removed key | Former collaborator and anyone holding only their key | Anything they already read or copied, old files, an incomplete rotation, any collaborator colluding with them |
| HG-6 | Compromise of one account, session or the IdP alone gives no plaintext | Account takeover, token theft, rogue IdP administrator | An attacker who also holds a compartment key file and passphrase, or who is enrolled as a recipient by a deceived owner (HT-9) |
| HG-7 | Local-only use, `.fsv` import and export and v1 and v2 vaults keep their present guarantees | All v1 adversaries | Anything a hosted migration changes, which must be versioned and documented |

Explicit non-guarantees for the hosted product: confidentiality in a browser session whose origin is hostile;
freshness without an independent anchor; availability; hiding who shares with whom or when; retroactive revocation;
control of what authorised people do with plaintext; recovery when every device and recovery path is lost; and any
audit, certification or "zero-knowledge" claim before the evidence in the gates exists.

### 7.7 Threats

Outcome key: every control is a **required design control, not implemented**. The Task column is where the control is
designed or built. *Residual* is what remains if the control works.

**Service compromise or misbehaviour**

| ID | Threat | Required control | Residual | Task |
|---|---|---|---|---|
| HT-1 | Service, operator or database reader reads vault contents | API schemas carry only opaque ciphertext, public keys and identifiers; canary-secret traffic and log inspection; extend the import-graph test to the hosted server | Holds only while the client is genuine (HT-33) | 051, 063 |
| HT-2 | Service substitutes a recipient or device public key at sharing or enrolment, so a DEK is wrapped to an attacker | Slots exist only through owner-signed policy, never through a service relationship; key fingerprints verified through the chosen trust anchor; visible key-change warnings | First contact is trust-on-first-use if users skip verification (D-4) | 049, 055 |
| HT-3 | Service rolls back, forks or shows different valid histories to different users or devices | Signed chains; locally persisted heads; independent checkpoint or witness (D-6); explicit "unverified" state | A colluding service and a first-use or new device are undetected without an independent anchor | 050, 058 |
| HT-4 | Service deletes, corrupts, withholds or delays objects, or targets one user | Integrity checks; client-held exports and offline copies; backups; monitoring | Availability is not provided by cryptography | 051, 062 |
| HT-5 | Metadata harvesting: identities, membership graph, UUIDs, slot counts, fingerprints, size buckets, timing, IPs | Random opaque identifiers; no names or labels stored unless approved (D-9); documented per-field visibility; retention limits | Graph and activity are inherent to a hosted service | 047, 061 |
| HT-6 | Harvest now, decrypt later of stored ciphertext and wraps | ML-KEM-768, 256-bit symmetric keys, as in Phase 2 | Unaudited constructions; Argon2id strength for key files | 064 |
| HT-7 | Server logs or audit trail altered to hide activity | Treat server logs as operational evidence only, never as vault history; ship to separate append-only storage | An operator with full control can alter unshipped logs | 061 |

**Identity and sessions**

| ID | Threat | Required control | Residual | Task |
|---|---|---|---|---|
| HT-8 | Account takeover by phishing, credential stuffing, stolen session or MFA reset abuse | Agreed MFA policy (D-8); short sessions and revocation; lockout and rate limits; takeover never yields key access | Attacker can fetch ciphertext, read metadata, deny service and attempt HT-9 | 052 |
| HT-9 | Attacker gets a slot on a compartment: the owner is tricked, through a taken-over account, a rogue IdP administrator or a request relayed by the service, into enrolling the attacker's public key | The owner adds a recipient only after typing in a check code for the key fingerprint received through a different channel ([enrolment.md](enrolment.md#41-steps)); requests that arrive through the service are untrusted; an IdP assertion alone never authorises a slot; notification on every slot change | A hurried owner who skips verification (D-4) | 049, 055 |
| HT-10 | Compromised or malicious IdP, or its administrator, mints tokens for any user | Validate issuer, audience, expiry and signature; IdP is trusted for authentication only; HT-9 control | Can impersonate to the service: metadata, relationship requests, denial of service | 052 |
| HT-11 | Identity confusion: email reuse or aliases, a local account registered with a victim's address then linked to the IdP, a deprovisioned subject reassigned | Key identities on immutable issuer plus subject; no linking by email alone; explicit two-sided linking; deprovisioning events; no identifier reuse | Operator process failures | 048, 052 |
| HT-12 | Token theft, replay, CSRF, open redirect, tokens in URLs, logs or browser storage | Short-lived audience-bound tokens; tokens never in URLs or logs; CSRF protection; secure storage choice per client | XSS in a browser (HT-36) | 052 |
| HT-13 | Password or MFA reset and helpdesk paths become a route to keys | A reset restores service access only, never key or device access; resets notify the owner and are audited | Social engineering of HT-9 | 052 |

**Authorisation (ReBAC)**

| ID | Threat | Required control | Residual | Task |
|---|---|---|---|---|
| HT-14 | Cross-tenant, cross-vault or cross-compartment access through a missing check, IDOR or confused deputy | Deny by default; central check on every route and lookup; unguessable identifiers are not a control; per-route deny tests | Whole-file objects expose all records' ciphertext to anyone who may fetch them (F-1) | 048, 053 |
| HT-15 | Privilege escalation through relationships: cycles, inheritance, delegation, self-granting; a relationship administrator granting themselves access | Explicit allow and deny matrix; no implicit inheritance unless approved; relationship writes need authority and are audited; relationship administration is separate from key access | A malicious administrator can still deny service and mislead an owner into sharing | 048, 053 |
| HT-16 | Stale or inconsistent authorisation: caches, replica lag, a revoked user reading or writing content created after revocation (the "new enemy" problem) | Revocation takes effect before later writes are accepted; consistency token on reads and writes; bounded cache lifetime | The window is whatever the design states, and must be stated | 053 |
| HT-17 | Authorisation or policy service outage causes fail-open behaviour | Fail closed; no allow cached beyond its lifetime; tested | Availability | 053, 061 |
| HT-18 | Relationship state diverges from cryptographic state: reader without a slot, slot without a relationship, graph differs from the signed policy | One authority for key access (the owner-signed policy); the relationship graph can only restrict further; mismatches reported to the owner | A mismatch yields denial or extra ciphertext visibility, not key access | 047, 048 |

**Collaborators and revocation**

| ID | Threat | Required control | Residual | Task |
|---|---|---|---|---|
| HT-19 | Malicious authorised collaborator: copies plaintext, deletes or corrupts their compartment, submits a whole-file write touching other records, forks history | Scope enforced per compartment by verifying clients and, if chosen, by the server (F-1, F-2); history kept; owner can restore earlier versions | Plaintext they were legitimately given cannot be controlled | 047, 056 |
| HT-20 | Former collaborator keeps access through an old DEK, old copies, or new ciphertext fetched before rotation | Service denies immediately; new header with a new DEK, then resealing of every live item (a `stale_policy` refusal of old-generation writes from the first commit); incomplete rotation shown; earlier versions stay under the old DEK until pruned or expired | Old data, earlier versions in storage and backups, and anything already obtained are permanent | 056 |
| HT-21 | Rotation needs an online authorised client, and only the vault owner can rotate (F-3, decided in D-1), so revocation stays incomplete while the owner is away and writers keep sealing under the old DEK | Writes to a compartment with pending rotation are blocked or flagged; owner told; owner delegation is not available by decision | A window of undetermined length that depends on the owner | 047, 056 |
| HT-22 | Offline edits made before a revocation or policy change arrive afterwards | Server rejects stale policy generation; client keeps them as a conflict; the owner decides whether to import; never auto-accepted | Content is already in the revoked person's hands | 050, 057 |
| HT-23 | Rotation races a concurrent write: a lost update, or an update sealed under a retired DEK | Item writes and rotation take the same compartment lock, so each is wholly before or after the other; an item event carries its policy generation and the service refuses one that is not the header's (`stale_policy`); the rotation commit is conditional on the compartment's change sequence and restore epoch | Retry effort | 047, 054 |

**Offline and synchronisation**

| ID | Threat | Required control | Residual | Task |
|---|---|---|---|---|
| HT-24 | Silent overwrite or lost update; the service cannot merge ciphertext | Version preconditions; conflict preserved on both sides; client-side reconciliation | User effort and decisions | 050, 057 |
| HT-25 | Replay, duplicate submission or a partial failure leaves unknown state | Idempotency keys bound to the client and request; atomic commit; retry-safe responses | None expected | 051, 054 |
| HT-26 | The offline queue and local cache hold sensitive data on disk and outlive logout or offboarding | Queue holds only already-sealed ciphertext; wipe on logout and on removal; stated storage-at-rest limits | A compromised device (non-goal) | 050, 057 |
| HT-27 | Local head state lost, copied, evicted or restored from backup, giving false freshness | Heads are best effort; the client shows verified, unverified and degraded states | New and restored devices (F-6) | 058 |
| HT-28 | Clock manipulation and cross-user ordering | Order by sequence and generation, never by time; times are informational | None for ordering | 047 |

**Devices, keys and recovery**

| ID | Threat | Required control | Residual | Task |
|---|---|---|---|---|
| HT-29 | Lost or stolen device or key file: the attacker guesses the key-file passphrase offline, and the ciphertext is now easier to fetch than a stolen file (T-4 worsens) | Argon2id and passphrase guidance; when a loss is reported the owner rotates every compartment whose key was on that device | What the device had already decrypted | 049, 055 |
| HT-30 | All owner keys and recovery paths lost, or the owner leaves holding the only owner key; with one owner per vault the whole vault is lost | Existing optional recovery contacts; explicit owner-risk acknowledgement at creation (IG-11); documentation that neither the service nor administrators can recover | Permanent loss. Accepted by decision: the organisation owns the process around the owner key (D-5) | 049, 065 |
| HT-31 | Users copy key files between devices or share them with teammates over insecure channels, or browser storage eviction deletes them (user responsibility, D-3) | Warnings at export and import; documentation; the owner can re-enrol a lost collaborator key | Accepted as user-managed; the service cannot see or prevent it | 049, 055 |
| HT-32 | Shared or copied key files give no per-person write attribution and no individual revocation; many per-compartment key files per person encourage reuse | Decided per compartment (D-3); every key has a required, owner-signed name shown in the audit history, and the service log records the submitting account (IG-12); UI recommends one key per person and shows active keys; ReBAC denies a removed account's service access; owner rotates for everyone to revoke a shared key | A name identifies a key and the log an account, not a person; a shared key holder is indistinguishable from the others by key alone | 049, 056, 061 |
| HT-45 | Recovery requests relayed through the service enable impersonation, phishing or denial of service | Keep recovery out of band, or authenticate requests (D-11); contacts keep verifying fingerprints (T-10) | As T-10 | 049 |
| HT-46 | An attacker holding only the owner's session submits a forged owner-key replacement; the service cannot check the proof (F-7), bumps the epoch and locks the real owner out of service writes | A replacement is held for a cancellable delay; the owner and collaborators are notified; only a signature from the current owner key cancels it (D-23); collaborators confirm the new key by check code | A genuine recovery takes the delay; an attacker who also holds the owner key is outside this control | 051, 069 |
| HT-47 | A point-in-time restore of service state silently reverses recent relationship changes, such as a collaborator removal, and returns access to a former collaborator | Service starts read-only after a restore; relationship and state changes are replayed from the separate append-only audit stream before writes resume; restore exercised | Changes lost from both the database and the stream | 061, 062 |
| HT-48 | Per-item objects expose more metadata: the number of items in a compartment, each item's size bucket, and which key wrote which item and when (D-28) | Random item ids; 4 KiB size buckets; names, kinds, values and item-internal times stay sealed; stated in the user guide and 12.7; no padding of counts | A compartment's item count and edit rhythm are visible to the service and to anyone who can read its storage | 054, 061, 080 |
| HT-49 | A stale or hostile writer overwrites a secret's current value (last write wins, D-25), or a tombstone silently removes it | Every replaced value stays in service history, the writer sees what was replaced, the replaced author's client reports "changed by" or "restored by" from its own `op_id`s, field-level replay limits collisions, and the owner can restore; prune never removes a latest version or one inside the 30 day floor | A replaced value is gone from the product if the owner prunes beyond the floor, or if only the replaced author's device held it and it was lost | 054, 057, 080 |
| HT-50 | A removed holder, helped by a malicious service, signs a successor to an item at the old generation after revocation, or a stale device replays old-generation events | Owner-signed cutover list per rotation; no new event at an older generation; generation never decreases along an item's events; `stale_policy` at the service; `rekey` resealing; overlapping rotations count every live item below the current generation | A new device's view of old generations rests on first-use trust once cutover lists are dropped (D-6); ciphertext and earlier versions already copied stay readable (HT-20) | 054, 056, 058, 080 |
| HT-51 | The service omits, hides or rolls back items or feed entries, or manipulates the change cursor | Per-item saved heads; a full metadata list at session start; the compartment digest; the cutover list as an authenticated checkpoint of what the owner saw; crash-safe cursor and a restore epoch | An item omitted from the very start from a device that never saw it is not detected (D-6, HT-3) | 054, 058, 080 |
| HT-52 | A restore of service state reverts a header to an older policy generation or DEK, or moves the change sequence backwards | Per-compartment audit of the highest generation and header hash; restored compartments are fenced (`restore_fence`) until repaired; `restore_epoch` invalidates cursors and rotation preconditions | Changes lost from both the database and the audit stream | 054, 061, 062 |

**Client delivery**

| ID | Threat | Required control | Residual | Task |
|---|---|---|---|---|
| HT-33 | A compromised web origin, CDN, administrator or deploy pipeline serves a modified client that steals secrets after sign-in | No cryptographic defence exists in a browser; restrict deployment access, sign builds, publish hashes, offer the signed desktop client, optionally restrict sensitive compartments to desktop (D-7) | Total loss of confidentiality for any session whose origin is hostile | 060 |
| HT-34 | Supply chain: Go modules, JavaScript, vendored WDS, build tools, CI | Pinned and reviewed dependencies, reproducible builds, provenance, manifest checks (already exist for WDS) | Upstream compromise | 060 |
| HT-35 | Desktop update channel compromised, downgrade attack, unsigned artifacts (UAT builds are unsigned today) | Signature verification against a pinned key, anti-downgrade, key-compromise runbook | Signing-key custody | 060 |
| HT-36 | XSS or injection through server-supplied strings (names, labels, errors) in an origin that now holds sessions and worker memory | Keep strict CSP and no `innerHTML`; treat every server string as untrusted; tests with hostile strings | Browser extensions and malware | 051, 063 |
| HT-37 | The hosted CSP must allow API connections, which relaxes the "static GET only" guarantee and allows exfiltration to the API origin | `connect-src` limited to the API origin; browser test asserts request shapes; secrets never in URLs or headers | Injected code can exfiltrate to the service itself | 060, 063 |
| HT-38 | Network attacker: TLS stripping, rogue CA, downgrade, on-path alteration | TLS 1.2 or later, HSTS, certificate management, optional pinning in the desktop client | Browser code delivery (HT-33) | 060, 061 |

**Operations**

| ID | Threat | Required control | Residual | Task |
|---|---|---|---|---|
| HT-39 | Abuse and resource exhaustion: 64 MiB objects, many requests, huge audit chains | Per-object and per-user quotas, rate limits, paging, timeouts | Availability | 051, 061 |
| HT-40 | Operator or database administrator reads metadata, edits relationships, deletes, or restores an old backup (rollback) | Least privilege, access logging, separation of duties; backups encrypted; client rollback detection (HT-3) | Rollback of un-witnessed state | 061, 062 |
| HT-41 | Logs, traces, error reports, metrics or backups capture tokens, identifiers or secrets | Log allowlist and redaction; no request bodies logged; canary-secret test | Operational mistakes | 061, 063 |
| HT-42 | Service secrets (database credentials, IdP client secrets, signing keys) leaked or never rotated | Secret manager; rotation and compromise runbooks | Operator practice | 061 |
| HT-43 | Retention, deletion and privacy duties conflict: ciphertext persists in backups and old copies; deletion requests against audit retention; data residency | Written retention and deletion rules; state that deletion cannot revoke copies | Legal and policy outcome for the operator (D-10) | 051, 061, 062 |
| HT-44 | Over-claiming ("enterprise-grade", "zero-knowledge") where browser delivery, metadata and the unaudited cryptography make it untrue | Claim gate in spec.md; precise wording; the unaudited notice stays until review is accepted | None if enforced | 060, 064 |

### 7.8 Assumptions and non-goals for the hosted product

- The organisation controls and can attest to the deployment environment, and operators are not assumed honest for
  confidentiality (that is the design point) but are assumed present for availability.
- Out-of-band verification remains the foundation of key authenticity until a trust anchor is decided (D-4).
- Time is informational. A hosted service does not give an independent timestamp, and a server timestamp is not
  proof (T-13).
- Non-goals: compromised endpoints (T-17), coercion, hiding that a vault or a share exists, deniability, and
  protection after every key and recovery path is lost.
- Decisions needed before the dependent design tasks are in the [Phase 3 archive](phases/phase-3-hosted-enterprise-vault.md#decisions-needing-user-approval).
  The identity and authorization design that answers HT-8 to HT-18 is in [authorization.md](authorization.md).
  Enrolment, key loss and recovery (HT-2, HT-9, HT-29 to HT-32, HT-45) are in [enrolment.md](enrolment.md).
