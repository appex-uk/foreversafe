# Quick starts

These quick starts cover supported evaluation paths. ForeverSafe is in user acceptance testing and has not been
independently audited. Use test data and keep independent vault and key backups.

No public UAT download is published yet. For source checks, build the repository locally. Published download or
checksum verification is blocked until TASK-104 is authorized.

## Personal client

### Prerequisites

- macOS for a native desktop build; macOS runtime evidence is arm64 UAT.
- Go, Make and the pinned WDS snapshot for a source build.
- An independent place to store a vault file and protected owner key file.
- A passphrase of at least 12 characters.

Windows and Linux are cross-build checks only, not runtime-supported personal paths. Container and desktop signatures
remain UAT controls, not production authentication.

### Build and verify

From a clean checkout:

```sh
make web
make build
make verify-release
./bin/fs -h
./bin/foreversafe-server -h
```

`make web` builds the pinned browser bundle. `make build` builds `bin/fs`, `bin/foreversafe-server` and
`bin/foreversafe-hosted`. `make verify-release` checks the committed browser pins and WDS manifest.

To open the local web client:

```sh
make run
```

Open `http://127.0.0.1:8080/`. Stop the server with Ctrl+C. The static server stores no vaults and never receives
plaintext or key files.

For the macOS desktop bundle:

```sh
make desktop
```

The result is under `desktop/build/bin/`. It is an ad-hoc-signed UAT application, not a notarized or production
installer.

### Create and back up a vault

1. Open the desktop or local web client and choose **Create vault**.
2. Enter a vault name and a unique passphrase of at least 12 characters.
3. Optionally configure recovery contacts. Do not skip backup for a quicker first run.
4. Download the owner key file and vault file, and verify that both files exist in separate locations.
5. Add a test item, then download another fresh vault backup after the change.

Without recovery contacts, losing the owner key file or its passphrase permanently makes the vault inaccessible.
The app cannot reset the passphrase or restore files. Browser and WebView storage can be cleared; neither is an
independent backup.

Continue with [Getting started](getting-started.md), [User guide](user-guide.md) and
[Security and architecture](security.md).

## Hosted evaluation

### Prerequisites

- Podman with an initialized and running VM or Docker-compatible runtime.
- `podman compose`, `curl`, `openssl` and `pg_dump`/`pg_restore` availability through the Compose environment.
- An approved PostgreSQL password supplied outside source control.
- An approved IdP issuer, audience and JWKS endpoint for a real deployment.
- External TLS termination for any public deployment.

The repository Compose stack is loopback-only evaluation transport. It does not provide public production TLS,
DNS, HSTS or production signing.

### Run the repeatable smoke

From the repository root:

```sh
make hosted-smoke
```

The smoke builds hosted and static images, starts PostgreSQL and both evaluation services, provisions a test account,
creates and reads a signed fixture root, restarts the hosted process, dumps and restores PostgreSQL into an isolated
database, and stops and restarts PostgreSQL to verify readiness. It removes the evaluation containers and volumes
after success.

The published `make hosted-smoke` workflow was passed in this environment on macOS/arm64 after starting the existing
Podman machine. The smoke exercises loopback HTTP and `sslmode=disable`; it does not demonstrate real IdP/JWKS,
external TLS or production RPO/RTO.

### Manual container evaluation

Build the two targets explicitly:

```sh
podman build --target hosted -t foreversafe-hosted:local .
podman build --target static -t foreversafe-static:local .
```

Set a credential outside source control:

```sh
export FOREVERSAFE_POSTGRES_PASSWORD="$(openssl rand -hex 32)"
podman compose --env-file compose.env.example up --build
```

The endpoints are:

- hosted API: `http://127.0.0.1:8080`
- static client: `http://127.0.0.1:8081`
- hosted liveness: `http://127.0.0.1:8080/live`
- hosted readiness: `http://127.0.0.1:8080/ready`

Stop and remove the evaluation stack:

```sh
podman compose down -v
```

Do not expose these HTTP ports publicly. IdP credentials and PostgreSQL DSNs must remain in the operator's secret
mechanism and must not be committed.

Continue with [Personal and hosted vaults](product-overview.md),
[Server and deployment](server.md) and [Hosted configuration example](hosted-config.example.env).

## UAT release candidates

The current source can produce and verify a local UAT candidate:

```sh
make release-candidate
make verify-release-candidate CANDIDATE=release-candidates/uat-task102
```

The candidate is unsigned UAT and is not a published or authenticated download. Checksums detect accidental changes
but do not authenticate the source or publisher. Windows artifacts are cross-build-only; macOS artifacts are ad-hoc
signed; container availability is recorded rather than assumed. See [Release candidates](release-candidates.md)
and [Release and update security](release-security.md).
