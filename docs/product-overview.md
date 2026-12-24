# Personal and hosted vaults

ForeverSafe protects vault contents on the client. A hosted service is not a password reset or decryption service:
authentication grants access to the service, while possession of the correct key file and passphrase decrypts and
changes vault data.

> ForeverSafe is in user acceptance testing and has not been independently audited. Use test data while evaluating
> it. Keep independent copies of important information.

## Choose a mode

| | Personal vault | Hosted evaluation |
|---|---|---|
| **Best described as** | An encrypted file kept and opened by the owner | A relay and store for opaque vault objects during evaluation |
| **Where plaintext exists** | On the owner's device while a vault is unlocked | On a participant's device while their key is unlocked |
| **Where encrypted data lives** | Local profile storage plus exported `.fsv` vault files | PostgreSQL object storage plus local device exports |
| **Sharing** | Optional recovery contacts; private compartment keys can be shared out of band | Experimental account relationships and compartment enrolment |
| **Offline use** | Local create, edit, backup and recovery workflows run without the hosted service | A pending queue and rebase logic exist, but hosted full-device synchronization is not complete |
| **Identity** | No service identity required | External IdP issuer and subject, browser session or local-password evaluation auth |
| **Key loss** | Owner key plus passphrase or a viable recovery circle is required | The same cryptographic ownership rules apply; service administrators cannot decrypt or reset keys |
| **Prerequisites** | Supported desktop build or local browser plus a key and passphrase | PostgreSQL, identity/JWKS configuration, a hosted process and TLS in front for public use |
| **Backup responsibility** | User keeps the vault file, key file and passphrase, and independent copies | User keeps client exports; operator backs up PostgreSQL and service state |
| **Production status** | UAT; platform signing and some runtime evidence remain incomplete | Evaluation-only; hosted conformance, RPO/RTO and signing gates remain incomplete |

## Personal vaults

A personal vault is owned by a key file and passphrase. The vault file contains encrypted content and public metadata;
the key file contains protected private-key material. The application normally generates and edits vault data in a
browser or WebAssembly worker and displays plaintext only on the unlocked device.

Personal clients support desktop, browser and CLI workflows. A desktop or browser profile is device-local storage,
not an external backup. The static web server only serves application code and files; it has no vault storage or
write API.

The owner can:

- create and open an owner-only vault;
- add passwords, notes and documents to compartments;
- export the vault and protected key files;
- configure optional recovery contacts;
- use private compartment keys with independent recipients.

Key loss is permanent unless a matching recovery circle can recover the vault. Losing the vault file or enough
contact shares also prevents recovery. Adding a recovery contact reissues shares but does not revoke old shares.

Keep a current `.fsv` export, an independent owner key-file backup and the passphrase. Browser storage can be cleared;
the request for persistent storage is not a backup.

For the local workflow, see [Getting started](getting-started.md), [User guide](user-guide.md) and
[Security and architecture](security.md).

## Hosted evaluation

The hosted process accepts opaque, client-signed objects and stores them in PostgreSQL. It may enforce account and
compartment relationships, validate public fields and protect object operations, but it does not receive vault
plaintext or the vault secret. Client cryptography remains responsible for encryption, decryption and signed history.

The hosted process starts with explicit PostgreSQL and identity settings, exposes liveness and readiness endpoints,
and supports an evaluation Compose deployment. The Compose stack is loopback-only and uses plain HTTP inside and
outside the container network; public deployment requires external TLS termination and approved identity configuration.
The static personal client is separate from the hosted API in this deployment.

Identity and ownership are independent concepts:

- **Identity** is who has signed in or which issuer/subject account is active.
- **Authorization** controls whether that account may call a vault or compartment operation.
- **Decryption** requires a vault or compartment key held by the client.
- **Ownership** is established by the owner key and signed vault policy, not by a session or database account.

A valid account session can therefore reach encrypted metadata or ciphertext for which it is authorized, without
being able to read it. A stolen session does not recover key files or passphrases.

### Sharing and compartments

The implemented hosted evaluation includes account, session and authorization state, compartment relationships,
authenticated item operations and PostgreSQL persistence. Private compartment enrollment and revocation designs also
exist in the client and specification, but public use must not assume a complete multi-user service.

The operator should treat the following as incomplete or externally gated:

- full hosted conformance and relationship management;
- complete offline reconciliation and synchronization;
- hosted key-loss, owner-epoch and collaborator recovery ceremonies;
- independent security review;
- external production standby and RPO/RTO targets;
- real platform signing and publication authorization;
- production TLS, DNS, HSTS and approved IdP operations.

The Phase 3 [authorization](authorization.md), [enrolment](enrolment.md), [synchronization](sync.md) and
[hosted API](hosted-api.md) documents are draft designs unless an implementation guide or test evidence says otherwise.
Their OpenAPI contract is [api/vaultapi/openapi.yaml](../api/vaultapi/openapi.yaml).

## Metadata and availability

Even when item bodies and names are encrypted, the hosted service can observe metadata such as account and relationship
state, vault and compartment identifiers, item counts and size buckets, public keys, fingerprints, edit timing and
operation history. It can also withhold, delay, roll back or corrupt service state. Cryptography protects contents
against an observer but does not provide availability or an independent freshness anchor.

Local and hosted item histories use sequences and generations rather than client clocks. A restored or forked service
state can still require a warning or repair flow; a new device cannot independently prove which copy is newest without
a previously observed head or external trust anchor.

## Key loss and recovery

The service cannot recreate an owner key, replace a passphrase or bypass key-file protection. Recovery contacts remain
an offline, out-of-band process: contacts verify request fingerprints and release their shares without sending private
key files or passphrases through the hosted service.

For an owner-only hosted vault, loss of the owner key and passphrase, or loss of all viable recovery paths, can make
the vault permanently inaccessible even though the hosted database retains ciphertext. Organization administrators
do not gain cryptographic recovery authority.

Collaboration can create a separate compartment-key responsibility: a removed or retired key does not make old copies,
previously downloaded plaintext or already obtained compartment keys unreadable.

## Operating choice

Use personal mode when:

- the device can keep protected key and vault files;
- the vault is primarily for one owner or recovery-circle holders;
- independent exports are the required backup boundary;
- no hosted service is needed.

Use hosted evaluation only when:

- the operator has PostgreSQL and approved IdP/JWKS configuration;
- participants understand that identities and relationships do not supply decryption;
- operators retain database, audit and restore evidence;
- TLS and public deployment gates are separately approved;
- the work is intentionally outside production claims.

For the evaluated deployment, configuration and container steps are in [Server and deployment](server.md). For
operator controls and recovery limits, see [Operational controls](operational-controls.md). Backups do not recover
lost client keys or passphrases.
