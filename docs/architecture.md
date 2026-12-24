# Internal architecture

This guide is a repository map for engineers. It links to the normative format, security and API references rather than
duplicating them.

ForeverSafe is a set of Go libraries and thin entry points used by a CLI, browser/Wasm client, Wails desktop wrapper,
static web server and evaluation hosted service. Cryptography and plaintext stay in client processes. The hosted service
stores and authorizes opaque objects; it is not production-ready and does not implement all of the design.

## System context

```text
+----------------------+       +----------------------+
| Local CLI (`fs`)      |       | Browser / Wails UI   |
| Go vault libraries    |       | JS + Go/Wasm worker  |
+----------+-----------+       +----------+-----------+
           |                              |
           | native .fsv / key files      | IndexedDB, downloads
           v                              v
      +-------------------------------------------+
      | internal/vault, crypto, shamir, enc, heads|
      +-------------------------------------------+

Local browser: optional static server serves files only.

+----------------+  HTTPS/session/JWT  +-----------------------+
| Hosted client  |-------------------->| `foreversafe-hosted`  |
| Browser/Wasm   |  opaque objects     | auth + authorization  |
+----------------+                     +----------+------------+
                                                   |
                                                   v
                                            PostgreSQL
                                            object state
```

The static `foreversafe-server` and hosted `foreversafe-hosted` are independent processes. The static server can run
without hosted infrastructure and never writes vault state. Compose evaluation runs both behind separate loopback ports.

## Repository map

| Path | Responsibility |
|---|---|
| `cmd/fs/` | CLI entry point, key/recovery commands and terminal I/O |
| `cmd/foreversafe-wasm/` | Browser/Wasm API exposing vault operations to JavaScript |
| `cmd/foreversafe-server/` | Static web server entry point |
| `cmd/foreversafe-hosted/` | Hosted process, configuration, auth middleware and lifecycle |
| `cmd/foreversafe-pin/` | Integrity-pin generation and verification |
| `internal/app/` | Client sessions and application orchestration |
| `internal/vault/` | Vault formats, compartments, items and verification |
| `internal/crypto/` | Cryptographic primitives and key-file operations |
| `internal/enc/`, `internal/shamir/` | Encoding and recovery-share implementation |
| `internal/heads/`, `internal/storage/` | Rollback/freshness state and local file storage |
| `internal/auth/`, `internal/authz/` | Hosted identity, sessions and authorization |
| `internal/hosted/` | Hosted object store, PostgreSQL, migrations and restore fencing |
| `internal/sync/` | Offline queue and resynchronization primitives |
| `internal/webserver/` | Static server configuration, security headers and telemetry |
| `internal/recordchain/` | Signed event-chain implementation |
| `api/*/openapi.yaml` | HTTP contract sources and generated API code |
| `web/` | Browser UI, Wasm worker, sync client and pinned WDS assets |
| `desktop/` | Wails wrapper and native save bridge |
| `test/browser/`, `test/` | Browser, desktop, deployment and release integration checks |
| `scripts/`, `Makefile` | Build, smoke, recovery and release automation |
| `docs/` | Maintained formats, guides and project specification |

Generated Go API code is committed under `api/*/api.gen.go`; edit the OpenAPI source and run the repository generation
target or tool flow rather than editing generated code. Generated browser and Wasm assets are built through `make web`.

## Local vault flow

```text
+-------------+  key/passphrase  +----------------+
| User        |----------------->| Key file       |
+------+------+                  +-------+--------+
       |                                 |
       v                                 v
+-----------------------------------------------+
| Browser UI / CLI / desktop / Wasm worker      |
| internal/app -> internal/vault -> internal/crypto |
+----------------------+------------------------+
                       |
              verify, encrypt, sign
                       |
       +---------------+----------------+
       v                                v
  .fsv vault file                 local profile
  (export/backup)                 IndexedDB/WebView
```

The CLI calls `internal/app`, `internal/vault`, `internal/storage`, `internal/heads` and the cryptographic packages
directly. Browser and desktop UI code calls the Wasm module through `web/worker.js` and `web/api.js`; the Wasm module
wraps the same Go packages.

The desktop wrapper adds only a native file-save bridge. It does not own vault decryption. A browser and desktop profile
are independent; `.fsv` and key files are the portable boundary.

Representatives:

- CLI operation: `cmd/fs/cli.go` -> `internal/vault` / `internal/storage`;
- Browser operation: `web/api.js` -> `web/worker.js` -> `cmd/foreversafe-wasm`;
- Desktop save: UI -> prepared bytes -> `desktop/App.SaveFile` -> native dialog.

Tests for these paths live beside the packages, in `test/browser/` and in `desktop/`.

## Hosted architecture

```text
+-------------+    TLS, bearer or __Host session    +--------------------------+
| Browser     |------------------------------------>| foreversafe-hosted       |
| Wasm worker | opaque object PUT/GET              | auth + JWT/CSRF boundary |
+------+------+                                     +------------+-------------+
       |                                                         |
       | decrypt/verify locally                                  v
       v                                                   authz Store
+-------------+                                                   |
| Vault keys  |                                                   v
+-------------+                                            PostgreSQL
                                                   objects, versions,
                                                   relationships,
                                                   change/audit state
```

`foreversafe-hosted` loads explicit PostgreSQL and identity configuration, migrates the database and serves a strict
vault API. Authentication is separate from vault ownership:

- a bearer JWT or browser session identifies an account;
- authorization checks the account and relationship;
- the client uses compartment and owner keys to seal or open opaque objects;
- the service never receives plaintext or a vault passphrase.

The main hosted packages are:

- `internal/auth`: account, session and IdP/JWKS authentication;
- `internal/authz`: relationships and authorization policy;
- `internal/hosted`: object, version, change-feed and restore behavior;
- `api/vaultapi`: strict generated controller and HTTP contract;
- `internal/hosted/migrations/`: PostgreSQL schema.

The hosted process is an evaluation implementation. The API contract and design documents describe additional sharing,
owner-epoch and offline behavior that is incomplete or explicitly unavailable. Status decisions live in
[hosted-api.md](hosted-api.md), [enrolment.md](enrolment.md), [sync.md](sync.md) and the implementation evidence in
the project specification.

## Representative hosted data flow

1. A browser creates a local IdP session or presents a bearer JWT.
2. The hosted process maps identity to an active account.
3. The vault API checks account and compartment relationship state.
4. The browser validates and opens a vault or compartment with a local key.
5. Item operations are sealed by the client and sent as opaque bodies.
6. PostgreSQL commits object/version/change metadata atomically where supported.
7. The client verifies the returned history and refreshes its local head.

No service code can decrypt those bodies. Account takeover can expose metadata and ciphertext but does not supply
vault keys or passphrases.

## Trust boundaries

```text
Trusted in current client process:
  passphrase, key material, decrypted plaintext, local session
          |
          | exported opaque or encrypted artifacts
          v
Separate portable boundary:
  .fsv vault files, key files, public fingerprints, recovery shares
          |
          v
Evaluation hosted boundary:
  account identity, opaque ciphertext, public keys, metadata,
  relationships, audit/change state
          |
          v
Operator boundary:
  PostgreSQL, auth snapshots, logs, backups, restore state
```

Important residuals:

- the static origin can replace all browser code and defeat confidentiality;
- browser/Wasm memory and device malware remain in scope;
- key files and passphrases are user-managed;
- hosted metadata, identifiers, item counts and timing remain observable;
- old vault copies, old compartment keys and previously disclosed plaintext can outlive revocation;
- a new or restored device cannot independently prove freshness without saved heads or an external trust anchor;
- Compose TLS and public IdP setup are external evaluation prerequisites.

See [security.md](security.md) and [threat-model.md](threat-model.md) for the complete residual-risk model.

## Storage and persistence

Personal storage:

- browser/WebView profile: IndexedDB and local vault/key state;
- CLI: `.fsv`, key files and configurable heads state;
- desktop: prepared bytes and native destination selected by the user;
- exports: user-managed `.fsv`, owner key and recovery artifacts.

Hosted storage:

- PostgreSQL: object bodies, versions, relationships, change/feed and audit state;
- auth directory: account, session and authorization snapshots;
- PostgreSQL volume `pgdata`;
- auth volume `hosted-auth`.

Database, auth-volume and client-key recovery are separate. A PostgreSQL restore does not restore a lost passphrase or
key file. Restore fencing is described in [operations.md](operations.md).

## Build and test surfaces

| Change area | Primary command or test |
|---|---|
| Go build and binaries | `make build` |
| Pinned browser bundle | `make web`, `make verify-release` |
| All Go tests | `make test` |
| Race and hosted verification | `make hosted-verification` |
| Hosted container smoke | `make hosted-smoke` |
| Restore/recovery exercise | `make recovery-exercise` |
| Desktop bundle | `make desktop` |
| Browser suite | `go test -count=1 ./test/browser` |
| Desktop tests | `go test -count=1 ./desktop` |
| Release candidate | `make release-candidate`, `make verify-release-candidate CANDIDATE=...` |

Read package and test files next to the implementation. For HTTP behavior, start with:

- `api/vaultapi/openapi.yaml`;
- `api/vaultapi/controller.go`;
- `api/vaultapi/controller_test.go`;
- `internal/hosted/`.

For cryptographic and vault behavior, start with `internal/vault/`, `internal/crypto/`, `internal/shamir/`,
`internal/recordchain/` and their adjacent tests.

## Unsupported or unverified paths

The repository contains implementation and design work, but the following remain unsupported as production claims:

- Windows, Linux and Intel-macOS native desktop runtime;
- hosted production standby, RPO/RTO and PITR;
- independent security review;
- real platform signing and notarization;
- public hosted SaaS or a production TLS/DNS deployment;
- publication of a licensing or release authority not present in this workspace.

These boundaries are tracked in [desktop-runtime-matrix.md](desktop-runtime-matrix.md),
[release-security.md](release-security.md), [operations.md](operations.md) and [spec.md](spec.md).
