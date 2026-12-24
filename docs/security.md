# Security and architecture

This is a technical overview of the implemented v1 design, not an assurance or audit report. **ForeverSafe and its
cryptography have not been independently audited.** The threat model and format specification contain further
details; where design and implementation differ, the implementation and verified tests describe current behaviour.

## Architecture and trust boundaries

```text
Desktop WebView or browser                         CLI
  HTML + JavaScript                                 Go
        |                                            |
  Go Wasm worker  --------------------->  vault and cryptography libraries
        |
  local IndexedDB profile <----> exported .fsv and protected key files
        |
  Wails desktop: native save dialog for prepared bytes
```

In the graphical client, cryptographic operations and unlocked vault state run in a Go WebAssembly worker on the
user's device. The interface handles inputs, displays plaintext on request, and manages local storage and files.
The desktop wrapper embeds the web assets; its native save bridge writes prepared bytes to a destination selected in
the system dialog. It does not expose vault operations to JavaScript. The CLI runs the Go libraries locally.

The optional local web server serves static assets and has no vault storage or share relay. It is not a security
boundary against compromised code delivery: a malicious server able to replace the page can supply code that steals
secrets. Desktop and browser profiles are independent; neither is an external backup. See
[server.md](server.md) for the CSP, asset pins, server settings and their limitations.

## Cryptographic suite

The formats select a fixed suite, with no user-facing algorithm negotiation:

| Purpose | Design |
|---|---|
| Vault secret | A fresh 32-byte random secret per vault, generated using Go's `crypto/rand`. |
| Content encryption | HKDF-SHA256 derives a content key from the secret and vault ID; XChaCha20-Poly1305 authenticates and encrypts the padded whole-vault content with a fresh 24-byte nonce. |
| Owner access | HPKE base mode wraps the vault secret to the owner's ML-KEM-768 public key, using HKDF-SHA256 and ChaCha20-Poly1305. |
| Recovery | Optional Shamir sharing over GF(2^8); each share is HPKE-wrapped to its contact's ML-KEM-768 key. |
| Key files | Argon2id derives a key from the passphrase; XChaCha20-Poly1305 protects the private-key seeds. Current defaults are 64 MiB, 3 iterations and 4 lanes, with a random salt. |
| Audit | ML-DSA-65 signs events chained with SHA-256; HMAC-SHA256 proofs bind owner replacement to knowledge of the vault secret. |

The Shamir implementation is project code and has not been independently reviewed. A strong passphrase matters:
an attacker with a protected key file can attempt offline guesses. The format defines key derivation, domain
separation, associated data, encodings and limits in [format.md](format.md).

## Recovery and identity

Recovery is disabled for an owner-only vault. When configured, a policy requires between 2 and 16 distinct contacts,
with a threshold between 2 and the number of contacts. The owner normally uses their own key and passphrase; recovery
instead needs a matching vault file and threshold of contacts. The contacts use their protected private keys to
unwrap shares and return them encrypted to a one-time recovery public key.

Share wrapping binds the vault ID, share set, slot and policy; returned shares also bind the request and recovery
key. There is no per-share verifiable secret sharing: an incorrect set fails content authentication but does not
identify the bad share. With extra usable replies, recovery can try other threshold-sized subsets.

Neither contact enrollment nor recovery requests have automatic authenticated identity or an authenticated key
exchange. Users must verify contact public-key fingerprints and recovery-request fingerprints through a separately
established trusted channel. A matching fingerprint alone does not establish a person's identity. A threshold of
colluding or compromised contacts with the vault file can recover it.

## Integrity, history and metadata

The file holds the encrypted content, owner and recovery public information, wrapped shares and a signed audit chain.
Contact names and public keys and open-compartment names and item values are inside the main encrypted content.
Phase 2 private compartments use separate padded 4 KiB XChaCha20-Poly1305 records and DEKs. Private item names,
values, kinds, MIME values, counts and timestamps are not plaintext in the private record or outer file. The outer
file can reveal private compartment UUIDs, open/private mode, record and slot counts, ciphertext bucket lengths,
public-key fingerprints and audit metadata. Compartment key holders can read and edit only their authorised private
record; owner sessions can read and edit open and private compartments.

Verification checks the signed hash chain and its relationship to the current encrypted content. Public verification
cannot verify the secret-dependent proof of an owner replacement; a secret holder can. A complete older valid vault
can pass verification: local clients remember previously seen heads and warn about rollback or divergent history,
but a new device or lost tracking state cannot establish freshness. Timestamps come from the client clock; there is
no independent timestamping.

## Changing contacts and rotation

Adding a recovery contact re-splits the existing secret and reissues wrapped shares. This is not revocation: old
shares and older vault copies remain usable together. Vault-secret rotation generates a new secret, reseals content
and reissues shares. It also rewraps private compartment owner access and preserves recipient slots. Recovery creates
new owner keys but does not by itself revoke previous recovery shares.

Removing a Phase 2 compartment recipient generates a new compartment DEK, reseals only that private record and
rewraps it for the owner and remaining recipients. The removed key cannot open the new record. It can still open old
vault copies, old record ciphertext and any plaintext or DEK it previously obtained. Adding a key does not reseal
the record. Key loss, offline copies and sharing of plaintext remain outside the revocation guarantee.

## Limits and operational risks

- Malware, malicious browser extensions, compromised operating systems and an attacker controlling the delivered
  application can read secrets while in use. CSP and asset integrity pins are defence in depth, not a substitute for
  a trusted build and device; pins delivered in the same page do not stop wholesale page replacement.
- Key and plaintext memory clearing is best effort. Go, the browser, the operating system and the clipboard may
  retain copies. Locking reduces exposure but cannot guarantee erasure.
- Local storage may be cleared or unavailable; persistent-storage requests can fail. Users must maintain current
  vault and key backups. Without an owner key and passphrase or a viable recovery circle, access is lost.
- Current desktop packages are UAT builds, not signed releases. Desktop startup, storage, network and platform
  behaviour still need the verification recorded in [TASK-028](phases/phase-3-hosted-enterprise-vault.md#task-028-wails-desktop-application); do not
  interpret a successful cross-build as Windows runtime verification.
- Browser and desktop release controls, signing and compromise response are specified in
  [Release and update security](release-security.md).
- No production-hosted multi-user service, independent timestamping, complete authenticated contact exchange or
  automatic external backup is established. An evaluation hosted process exists for local and container testing; it
  must not be treated as a production service.

## Further review

- [File format and cryptographic inputs](format.md)
- [Threat model and residual risks](threat-model.md)
- [Wasm API](wasm-api.md) and [local server security](server.md)
- [Browser test approach](browser-tests.md) and the [current specification and phase index](spec.md#phases)

Tests can demonstrate specified behaviour, not prove security. Pending hardening and verification are tracked in the
specification; no audit, formal proof or certification is claimed.

## Report a security issue

Do not publish a live secret, key, passphrase, request body or recoverable plaintext in a public issue or report.
There is no configured security disclosure email or verified GitHub Security Advisory contact in this workspace.
Before public disclosure, report the finding to the repository maintainer or approved owner through a private
channel. Include reproduction steps, affected source revision and artifact, expected/observed behavior, impact and
suggested mitigation without including exploitable secret material.

Until a private disclosure channel is published, treat the release as UAT and do not send sensitive findings through
public project issue trackers.

## Production gates

The following external and technical gates are not met by UAT evidence:

- independent security review and cryptographic audit;
- approved Apple, Authenticode or package signing identities;
- Windows runtime storage-lock evidence;
- Linux and Intel-macOS desktop runtime evidence;
- approved publication and distribution authority;
- production TLS, DNS, HSTS and external IdP operations;
- infrastructure RPO/RTO and real standby/PITR evidence.

Do not describe the project or any artifact as production-ready, certified or independently verified until those
gates are satisfied. Release candidates remain UAT unless their recorded evidence says otherwise.
