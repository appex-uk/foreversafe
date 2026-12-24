# Project specification: ForeverSafe

The canonical plan for the current phase. [simple.md](../simple.md) is background, not the current specification.

## Objective

A client-side-encrypted, portable vault for secrets and documents, with optional recovery contacts and a self-hosted
collaboration model. Make its real capabilities, requirements and limitations understandable and accessible to users.

## Phases

| Phase | Status | Tasks | Document | Summary |
|---|---|---|---|---|
| 1. MVP and open compartments | Complete, with carried-over tasks | TASK-001 to TASK-037 | [phase-1-mvp.md](phases/phase-1-mvp.md) | CLI, Wasm client, local static server and web app, desktop app, optional recovery contacts, open (organisational) compartments. TASK-016 is deferred |
| 2. Private compartments | Complete | TASK-038 to TASK-045 | [phase-2-private-compartments.md](phases/phase-2-private-compartments.md) | Per-compartment keys, vault format 2, scoped sessions, automatic key revocation |
| 3. Hosted enterprise vault | **Current**, implementation and release gates | TASK-046 to TASK-096 | [This file](#phase-3-hosted-enterprise-vault-current) and [completed-task archive](phases/phase-3-hosted-enterprise-vault.md) | One organisation, hosted service, sharing per compartment, identity and authorization, offline editing |

Open tasks from earlier phases (TASK-009, TASK-014, TASK-017, TASK-028) are in
[Carried-over tasks](#carried-over-tasks-from-earlier-phases).

Completed Phase 3 tasks are archived in
[phase-3-hosted-enterprise-vault.md](phases/phase-3-hosted-enterprise-vault.md). Live Phase 3 work remains below.

Design documents for the current phase: [authorization.md](authorization.md), [enrolment.md](enrolment.md),
[sync.md](sync.md), [hosted-api.md](hosted-api.md) with the contract in [api/](../api/), the approved
[item-objects.md](item-objects.md) (TASK-079, which would amend several of these),
[format.md sections 12 to 14](format.md#12-hosted-storage-and-synchronisation-draft-design-phase-3) and
[threat-model.md section 7](threat-model.md#7-phase-3-hosted-deployment-threat-model).

## Standing constraints

- Keep vault secrets, private keys, passphrases and plaintext on the client; authentication is not decryption. Preserve
  the fixed cryptographic suite, portable compatibility and client trust boundaries described in
  [Phase 3](phases/phase-3-hosted-enterprise-vault.md#phase-3-hosted-enterprise-vault-rollover-snapshot).
- The product is in UAT and has not been independently audited. Do not claim production or enterprise security
  readiness without satisfying the [release gates](phases/phase-3-hosted-enterprise-vault.md#phase-3-acceptance-and-security-gates),
  including the deferred independent review (TASK-064). State the browser-origin and data-loss limitations.
- Use the Go version in `go.mod`; preserve the crypto core's injectable randomness, no file/network access and Wasm
  support. Do not edit the vendored Web Design System; after web changes run `make web` to regenerate integrity pins.
- Use focused tests during each task. At independently released integration milestones run
  `go test -race -count=1 ./...` and `make lint`; preserve task-specific checks and document any blocked checks.

## Phase 4: Product readiness and adoption (current)

### Objective and scope

Make ForeverSafe easy to evaluate, install, configure and operate, then present verified downloads and documentation
on a product website. Identify and close adoption gaps before writing the final how-to documentation. Deliver
session-sized work in dependency order, and avoid presenting a UAT build as a production release.

In scope: personal and hosted/enterprise experiences; deployable artifacts and configuration; release and verification
processes; user, administrator, contributor and team onboarding documentation; and a website distinct from the
existing vault client.
Out of scope unless separately agreed: new vault features, production-readiness claims, automatic updates, a hosted
SaaS offering and a new deployment platform. Independent security review remains a launch gate, not evidence supplied
by this phase.

### Baseline and adoption gaps

- The local `fs` and `foreversafe-server` binaries build with `make build`; the latter serves static web files, not
  the hosted API. Hosted API, auth and PostgreSQL components exist, but no hosted command is visible under `cmd/`.
  Confirm actual end-to-end wiring and missing operator workflows before prescribing an image or claiming deployability.
- The TASK-095 baseline found no Dockerfile, Compose file, release workflows, published artifacts or license file.
  TASK-099 and TASK-102 later added a Dockerfile, Compose evaluation stack, local release-candidate scripts and
  artifacts. Published releases and licensing remain unconfirmed; distribution, supported platforms, licensing and
  signing authority still require external decisions before public publication.
- `web/wds` is the canonical WDS source for the app and website; `wds.manifest` verifies its contents. `make desktop`
  can install Wails and needs platform prerequisites.
- Existing getting-started and security documents are useful, but the README calls hosted features unimplemented while
  Phase 3 records implementations; the desktop README is Wails template text. Configuration and operator setup must
  describe what actually runs, including auth, persistence, TLS, backups and secrets, not design-only options.
- Desktop signing and provenance are specified in [release-security.md](release-security.md), not demonstrated with
  real signing credentials. Windows locking still requires a Windows runtime (TASK-014); desktop end-to-end platform
  behavior also needs real runtime evidence. External restore targets and independent review remain open.

### Phase acceptance criteria

- [ ] A clean adopter can build or obtain the supported artifacts, verify their origin and run the supported personal
  and self-hosted journeys without undocumented dependencies.
- [ ] A secure, reproducible deployment path and release process exist, with tested configuration, backups and
  failure behavior; UAT artifacts and any unsupported platforms are labelled accurately.
- [ ] Documentation explains personal versus hosted use, quick starts, configuration, administration, security,
  recovery, troubleshooting and contributing; commands are exercised against the actual artifacts.
- [ ] A new team member can understand the system's internal structure, set up a development environment, navigate
  the code and safely follow the release process using maintained, verified documentation.
- [ ] A website presents the product, verified download links and the maintained documentation; it does not claim
  unverified security, certification, production readiness or unsupported availability.
- [ ] Release gates, unresolved external decisions and evidence are recorded honestly; no launch is implied.

### Work breakdown structure

Each planned task becomes `ready` only after its prerequisites and any necessary user decisions are resolved.
Where inspection reveals that a task spans more than one session, split it before implementation.

### TASK-095: Inventory adoption journeys and release gaps
- **Status:** complete
- **Depends on:** none
- **Purpose:** Establish what an adopter can actually run before selecting implementation or writing final guides.
- **Deliverables:** Concise evidence and actionable follow-ups in this spec, covering clean-source builds, CLI,
  desktop, static server, hosted API wiring, identity/provisioning, storage and migration, configuration, licenses,
  supported platforms and release assets.
- **Acceptance criteria:**
  - [ ] Trace entry points and perform feasible clean-environment build/start checks without assuming deployed services.
  - [ ] Record proven capabilities versus design-only or untested behavior, prioritized gaps, owners/dependencies and
    decisions needed; split or revise the tasks below if the evidence requires it.
  - [ ] Identify available local release artifacts separately from any unverified published releases.
- **Verification:** Record exact commands, outcomes, missing prerequisites and relevant source references in Evidence.
- **Evidence:** 2026-12-21. `make build` passed and produced local binaries `bin/fs` and `bin/foreversafe-server`.
  `make verify-release` passed: integrity-pin checks and both pinned-bundle tests passed. `make web` passed on this
  machine because an adjacent external WDS checkout was present; it rebuilt `web/foreversafe.wasm`, copied `wasm_exec.js`,
  vendored WDS assets,
  updated `wds.manifest` and repinned `web/index.html`. The web target is therefore locally reproducible only with an
  implicit external checkout or source override; TASK-096 later supplied a checked-in clean-build input.
  Focused tests passed: `go test -count=1 ./cmd/fs ./internal/webserver ./internal/hosted ./internal/storage`.
  `./bin/fs -h` exposed the CLI commands, and a 2-of-2 vault was created and verified with generated test contacts
  (`./bin/fs keygen`, `./bin/fs init`, `./bin/fs verify`) in `/tmp/foreversafe-task095`; the temporary test vault and
  keys were then removed. `./bin/foreversafe-server -h` exposed loopback/static-server flags. A temporary server on
  `127.0.0.1:18080` returned `HTTP/1.1 200 OK` for `/` with pinned-web CSP and integrity headers.
  `make desktop` passed on macOS/arm64 with Wails v2.17.2 and produced
  `desktop/build/bin/ForeverSafe.app/Contents/MacOS/foreversafe`; launch, WebView/Wasm load and file/save runtime
  behavior remain in TASK-101. This environment cannot perform Windows runtime evidence.
  Hosted implementation exists in `internal/hosted`, including PostgreSQL, migrations and restore/read-only fencing,
  and hosted packages pass focused tests, but no hosted executable entry point exists under `cmd/`; hosted design
  documents must not be treated as deployed behavior. PostgreSQL setup/migrations and provisioning are unexercised as
  an operator process in this inventory.
  Release/container findings: no `Dockerfile`, Compose file, `.github` workflow, `LICENSE` file or published-release
  metadata was found. `bin/` contains only the locally built CLI and static-server binaries; they are not published
  or authenticated releases. Wails is currently available in this environment, but desktop signing/prerequisites,
  Windows runtime and release provenance are unverified.
- **Notes:** Prioritized follow-ups: (1) TASK-096, make WDS input explicit and repeatable; (2) TASK-097, verify the need
  and scope a real hosted entry point; (3) TASK-098, define safe hosted configuration and provisioning;
  (4) TASK-099/TASK-100, package and smoke-test a deployment once TASK-097/098 are complete;
  (5) TASK-101, perform actual desktop runtime checks and retain Windows/TASK-014 as a separate gate;
  (6) TASK-102-104, build/rehearse UAT release distribution only after platform and signing decisions.
  License, domain, hosting, signing authority, distribution location and supported-platform decisions remain external
  blockers and must not be inferred from local build success.

### TASK-096: Make web build inputs reproducible
- **Status:** complete
- **Depends on:** TASK-095
- **Purpose:** Let a clean checkout assemble the pinned client without an implicit sibling checkout.
- **Deliverables:** A reviewed, versioned way to obtain or provide the canonical WDS and reproducible build instructions.
- **Acceptance criteria:** A clean build uses explicit, verifiable inputs, preserves the WDS no-edit rule and produces a
  working integrity-pinned client without relying on an undocumented local directory.
- **Verification:** Build in a clean checkout/environment; run `make verify-release` and relevant browser tests.
- **Evidence:** 2026-12-21. Added a checked-in duplicate WDS runtime snapshot and lock metadata
  (`revision`, `snapshot_sha256`, `source`, `snapshot_status`). `Makefile` used that snapshot as a default build input,
  verified required runtime files, copied it into `web/wds`, and provided an explicit external-checkout update command.
  Added a test to verify the lock hash and snapshot/bundle consistency.
  `make web` passed, `make verify-release` passed including WDS manifest and lock tests, and a clean-copy build passed
  in `/tmp/foreversafe-task096-clean` with no adjacent WDS checkout. Lock metadata records the canonical revision and
  source working-tree state used to create the snapshot; `wds.manifest` provides exact file hashes regardless of git
  state.
- **Notes:** The original snapshot workflow is superseded by TASK-129, which makes `web/wds` canonical and removes the
  duplicate snapshot and sibling-repository dependency.

### TASK-097: Assemble a runnable hosted service
- **Status:** complete
- **Depends on:** TASK-095
- **Purpose:** Expose the implemented hosted components through a real service entry point, if the inventory confirms
  the missing wiring.
- **Deliverables:** Hosted executable and lifecycle wiring for the reviewed API, auth and persistent stores; explicit
  startup errors and shutdown behavior. Split bootstrap or provisioning into follow-up tasks if required.
- **Acceptance criteria:** A real process starts with explicit configuration, persists data across restart and serves
  authenticated and authorized requests without weakening client-side key boundaries.
- **Verification:** Focused process/integration tests including restart, denied requests and failed dependencies.
- **Evidence:** 2026-12-21. Added `cmd/foreversafe-hosted` and included it in `make build` as
  `bin/foreversafe-hosted`. The process requires `-postgres-dsn`, `-auth-dir`, `-issuer`, `-audience` and `-jwks-url`,
  migrates PostgreSQL, loads/persists account, session and authorization state, wires the strict vault API controller,
  serves `/live` and `/ready`, rejects missing authentication and ignores the test-only account header.
  `go test -count=1 ./api/vaultapi ./internal/auth ./internal/authz ./internal/hosted` passed.
  With local PostgreSQL at `/tmp:5432`, the executable started, `/live` and `/ready` returned HTTP 200, unauthenticated
  API and `X-Foreversafe-Account: owner` requests both returned HTTP 401, and a second process start reused the same
  PostgreSQL and `/tmp/foreversafe-hosted-smoke` auth directory with both health endpoints returning HTTP 200.
  Missing configuration exited with `postgres DSN is required`; an unreachable PostgreSQL dependency exited with a
  connection refusal. The authorization snapshot was persisted with mode `0600`.
- **Notes:** This task exposes lifecycle and storage wiring but does not add safe operator provisioning or a complete
  configuration reference; those remain TASK-098.

### TASK-098: Complete hosted configuration and bootstrap
- **Status:** complete
- **Depends on:** TASK-097
- **Purpose:** Enable an operator to initialize and configure the service without unsafe implicit defaults.
- **Deliverables:** Validated configuration and a repeatable initial admin/account provisioning path; secret handling
  and database setup/migration behavior, with an example containing no credentials.
- **Acceptance criteria:** Missing or inconsistent required settings fail explicitly; an operator can provision and
  sign in without placing vault keys or plaintext on the service.
- **Verification:** Focused validation, bootstrap, authentication and persistence tests.
- **Evidence:** 2026-12-21. Added environment-variable defaults for every hosted setting, with flags retaining precedence;
  `Config.Validate` requires all settings, positive durations, HTTPS issuer/JWKS URLs and a parseable PostgreSQL DSN.
  Added secure auth-directory handling (`0700`) and `0600` account/authorization snapshot persistence.
  Added `foreversafe-hosted bootstrap-admin` for repeatable IdP account provisioning; it rejects conflicting identity
  bindings and never writes plaintext, vault keys or database credentials.
  Added [hosted-config.example.env](hosted-config.example.env) and operator instructions in [server.md](server.md).
  Focused tests passed for environment configuration and bootstrap identity persistence.
  Manual process checks passed: environment-only startup reached `/live` and `/ready` with HTTP 200, and a bootstrapped
  active account created a browser session with HTTP 201; rerunning bootstrap produced the same account and
  rerunning with a conflicting subject exited explicitly. A missing DSN, unreachable PostgreSQL and insecure auth
  directory behavior were checked without embedding credentials.
- **Notes:** Database secrets remain operator-provided; this task does not add container secret management or external
  provisioning automation. Local-password provisioning and IdP/JWKS key onboarding remain separate operator workflows.

### TASK-099: Package the hosted service for containers
- **Status:** complete
- **Depends on:** TASK-096, TASK-098
- **Purpose:** Give adopters a repeatable self-hosted deployment rather than an image that only serves static assets.
- **Deliverables:** Minimal production-oriented Dockerfile and a local evaluation Compose setup for the actual hosted
  service, database and client as appropriate; explicit persistence and configuration.
- **Acceptance criteria:** Image builds from explicit inputs, runs without embedded credentials and with a non-root
  runtime where feasible; evaluation deployment starts, retains data across restart and states its TLS limitations.
- **Verification:** Clean container build, health/readiness and restart/persistence smoke checks; inspect image contents.
- **Evidence:** 2026-12-21. Added a multi-stage [Dockerfile](../Dockerfile) for hosted and static runtime targets and
  [.dockerignore](../.dockerignore). Both runtime stages use UID/GID 100/101 `foreversafe`, drop Linux capabilities,
  use read-only container roots and have no embedded database credential. Added
  [compose.yaml](../compose.yaml) and [compose.env.example](../compose.env.example) with PostgreSQL, hosted API,
  static client, `pgdata` and `hosted-auth` volumes, health checks and loopback publication.
  The Dockerfile build passed for both targets under Podman; hosted and static images ran as non-root and served
  `/live`/`/ready` and the pinned client. `podman compose config` passed with an external evaluation password.
  Container recreation smoke found and fixed mounted-volume snapshot renames: account, session and authorization
  snapshots now create temporary files beside the destination instead of `/tmp`, preserving atomic rename semantics
  across named volumes.
  A bootstrapped account signed in successfully, recreated-session state reached step-up enforcement rather than
  invalid-session rejection, and a PostgreSQL row in `hosted_vaults` remained after containers were recreated.
  The evaluation stack was removed with `podman compose down -v` after verification.
- **Notes:** Compose transport is plain HTTP on loopback and PostgreSQL uses `sslmode=disable` on the Compose network;
  public use requires external TLS termination. The static and hosted containers are separate; a reverse proxy or
  future same-origin integration is required for browser/API deployment, and remains outside this task.

### TASK-100: Exercise the self-hosted adopter journey
- **Status:** complete
- **Depends on:** TASK-099
- **Purpose:** Prove deployment, authentication, backup and recovery work together before documenting them.
- **Deliverables:** Repeatable integration smoke checks and captured limitations for a fresh deployment.
- **Acceptance criteria:** Provision an account, access a vault, restart the service and exercise a supported
  backup/restore in isolation; failed configuration and dependency failures are visible.
- **Verification:** Run the deployment smoke and relevant hosted/recovery tests; record prerequisites and outcomes.
- **Evidence:** 2026-12-21. Added `scripts/hosted-smoke.sh` and `make hosted-smoke`. The smoke starts PostgreSQL,
  pre-provisions a named auth volume with `bootstrap-admin -vault-id`, starts hosted and static containers, signs in,
  lists vaults, creates and reads a signed fixture root, restarts the hosted container and confirms read-back,
  dumps PostgreSQL to a custom dump, creates an isolated `foreversafe_restore` database, restores and verifies the vault
  row, stops PostgreSQL and observes `/ready` return HTTP 503, then restores PostgreSQL and readiness.
  `make hosted-smoke` passed under Podman on macOS/arm64. The script cleans containers and named volumes after success.
  Focused deployment tests and hosted/bootstrap unit tests pass.
- **Notes:** The smoke uses plain loopback HTTP and `sslmode=disable` inside Compose. It does not verify real TLS,
  external IdP/JWKS, desktop key recovery or infrastructure RPO/RTO. The smoke exercises PostgreSQL backup/restore
  mechanics in an isolated database, not a production restore fence or operator backup target.

### TASK-101: Verify supported desktop runtimes
- **Status:** complete
- **Depends on:** TASK-095
- **Purpose:** Establish an evidence-based desktop platform matrix.
- **Deliverables:** Actual desktop runtime checks for each proposed platform; Windows storage checks tracked by
  TASK-014 remain a separate required gate.
- **Acceptance criteria:** Exercise launch, WebView/Wasm load, local storage, file save/import and offline operation on
  each claimed platform; unsupported or untested combinations remain explicitly labelled.
- **Verification:** Record machine/OS/architecture, commands and observable results; do not substitute cross-compiles.
- **Evidence:** 2026-12-21. Recorded macOS 26.7.3 / Darwin 25.6.0 / arm64 and Wails v2.17.2 in
  [desktop-runtime-matrix.md](desktop-runtime-matrix.md). `make desktop` built
  `desktop/build/bin/ForeverSafe.app/Contents/MacOS/foreversafe`; the app binary remained running after launch.
  `go test -count=1 ./test/browser -run 'Test(FullScenarioThroughTheUI|App|VendoredWDSManifest)'` passed.
  Desktop tests passed for pinned assets, valid Wasm, desktop/web Wasm hash consistency, private file writes and
  security headers. `codesign` showed the macOS artifact uses an ad-hoc signature, not production signing.
  `GOOS=windows GOARCH=amd64 go build ./...` passed as a cross-build only; Windows execution remains blocked and
  belongs to TASK-014.
- **Notes:** Native macOS IndexedDB, file-dialog and offline UI behavior is not claimed as manually runtime-verified;
  the browser e2e suite and desktop unit/bundle tests provide evidence for the pinned client and save boundary.
  Linux and Intel-macOS runtimes are not claimed. Windows, Linux and production signatures remain unresolved separate
  gates rather than supported combinations.

### TASK-102: Build repeatable release artifacts
- **Status:** complete
- **Depends on:** TASK-096, TASK-101
- **Purpose:** Build the selected CLI, web, desktop and container deliverables from a known source revision.
- **Deliverables:** Versioned build recipe and platform/architecture matrix with checksums and source provenance.
- **Acceptance criteria:** A clean release candidate builds the supported artifacts with explicit tool versions and
  source inputs; each artifact is clearly labelled UAT or production according to evidence. Windows must not be
  claimed fully supported until TASK-014 passes on Windows.
- **Verification:** Build and smoke-test each selected artifact; independently check checksums and provenance.
- **Evidence:** 2026-12-21. Added [build-release.sh](../scripts/build-release.sh),
  [verify-release-candidate.sh](../scripts/verify-release-candidate.sh),
  [release-candidates.md](release-candidates.md) and `make release-candidate` /
  `make verify-release-candidate CANDIDATE=...`.
  The recipe uses Go 1.27.1 on macOS 26.7.3/Darwin arm64, Wails v2.17.2 and the checked-in WDS snapshot.
  A persistent UAT candidate is at [release-candidates/uat-task102](../release-candidates/uat-task102).
  It contains native macOS CLI binaries, linux/amd64 and windows/amd64 cross-builds, pinned web and macOS app archives,
  platform matrix, tool/source provenance and SHA-256SUMS. The independent verifier passed every checksum.
  Native CLI help and web integrity checks passed; macOS app build/codesign verification and launch smoke passed.
  Container images were not built because Podman was unavailable and that fact is recorded in container-status.txt.
  The workspace is not a Git repository, so source_commit is explicitly `not-a-git-repository` rather than fabricated;
  source provenance remains limited until Git metadata or an external build attestation is available.
- **Notes:** Windows artifacts are cross-build-only; Windows support remains blocked until TASK-014 runtime evidence.
  macOS artifacts are ad-hoc-signed UAT, not production-signed or notarized. Container images require an available
  Podman/Docker engine and remain UAT. Signing and authenticated publication are TASK-103/104.

### TASK-103: Establish signing and artifact verification
- **Status:** blocked
- **Depends on:** TASK-102
- **Purpose:** Implement the applicable release-security controls using real, approved signing identities.
- **Deliverables:** Protected signing, verification and key-compromise/rotation procedures for selected platforms.
- **Acceptance criteria:** Signing credentials are unavailable to untrusted builds; valid artifacts verify and altered
  artifacts fail; any manual update path and downgrade limitations are explicit. Do not simulate production signing.
- **Verification:** Test actual platform signatures and tampered artifacts; record signer and evidence. External
  credentials or approval are blockers, not passing results.
- **Blocked by:** No approved signing identity, private key or protected signing environment is available in this
  workspace. A real Apple, Authenticode or release-GPG signature cannot be created or claimed here.
- **Evidence:** 2026-12-21. Added `scripts/sign-release-candidate.sh` and `make sign-release-candidate`; it requires
  `FOREVERSAFE_SIGNING_KEY_FINGERPRINT`, refuses when the approved secret key is unavailable, creates a detached GPG
  signature over `SHA256SUMS`, and exports public verifier metadata. It does not create or simulate a platform identity.
  `scripts/verify-release-candidate.sh` now verifies SHA-256 checksums, validates a present detached GPG manifest and
  public key, rejects tampered artifacts, and explicitly warns that unsigned UAT checksums are not authentication.
  Added the signing and compromise procedure to [release-security.md](release-security.md).
  Focused tests passed for missing external identity rejection and tampered-checksum failure. The existing
  `release-candidates/uat-task102` candidate passed all SHA-256 checks and was explicitly reported as unsigned UAT;
  `make sign-release-candidate CANDIDATE=...` was executed and refused with
  `FOREVERSAFE_SIGNING_KEY_FINGERPRINT is required`.

### TASK-104: Publish a traceable UAT release
- **Status:** planned
- **Depends on:** TASK-102
- **Purpose:** Provide a usable, clearly labelled distribution path without bypassing production release gates.
- **Deliverables:** Approved release procedure, artifacts, checksums, provenance and release notes; signed artifacts
  only where TASK-103 is complete, otherwise explicit UAT restrictions.
- **Acceptance criteria:** A clean user can retrieve and check each published artifact from an approved source;
  unsupported or unsigned artifacts are identified, checksums are not presented as authentication, and no production
  claim is made.
- **Verification:** Rehearse publication or publish only with authorization; download and verify each artifact.
- **Evidence:** Not yet implemented.

### TASK-105: Design the documentation structure
- **Status:** complete
- **Depends on:** TASK-100, TASK-102
- **Purpose:** Organize accurate, maintainable guidance around real adopter journeys.
- **Deliverables:** Documentation map, audience and ownership, canonical sources and migration plan for existing docs.
- **Acceptance criteria:** Separate personal users, collaborators, administrators, contributors and maintainers;
  distinguish current behavior from draft design and link canonical API contracts. Identify the supported website
  documentation source and which team-facing material, if any, is appropriate to publish.
- **Verification:** Review the map against TASK-095 findings and completed artifact/deployment evidence.
- **Evidence:** 2026-12-21. Added [documentation.md](documentation.md) with audience journeys and ownership,
  canonical sources and precedence, status labels, existing-document disposition, and a migration sequence for
  TASK-106 onward. The map distinguishes personal, collaborator, administrator, contributor and maintainer audiences;
  identifies Markdown in `docs/` plus the root README as the future website source; and defines public publication
  boundaries for draft hosted design, team internals and maintainer-only release material. It links the base,
  authentication and hosted vault OpenAPI contracts and reconciles their implementation status through explicit source,
  test and phase precedence. A Python relative-link check passed for README, this specification and the new map.
  `make verify-release` passed the pinned browser bundle and browser manifest checks.

### TASK-106: Explain personal and hosted vaults
- **Status:** complete
- **Depends on:** TASK-105
- **Purpose:** Give users a professional, accurate product overview and help them choose a mode.
- **Deliverables:** Product overview and comparison of local/personal and hosted/enterprise workflows, capabilities,
  prerequisites, trust boundaries, recovery and limitations.
- **Acceptance criteria:** Explain ownership, sharing, identity versus decryption, metadata, offline use and key loss
  against verified behavior; clearly label UAT and unaudited status.
- **Verification:** Cross-check every claim against the implementation, tests and threat model.
- **Evidence:** 2026-12-21. Added [product-overview.md](product-overview.md) comparing personal and hosted modes,
  including prerequisites, ownership versus identity versus decryption, sharing, metadata visibility, offline use,
  key loss, recovery, operator responsibilities and evaluation-only status. The overview distinguishes the runnable
  static/personal client and hosted evaluation process from incomplete sharing, full synchronization and production
  deployment controls; it explicitly labels UAT and unaudited status and links local, operator, hosted API and threat
  references. Verification passed `go test -count=1 ./internal/sync ./internal/auth ./internal/authz ./internal/hosted`,
  `make verify-release`, and a Python relative-link check across the README, documentation map, overview and spec.

### TASK-107: Write and exercise quick starts
- **Status:** blocked
- **Depends on:** TASK-105, TASK-104
- **Blocked by:** TASK-104 has not published an approved UAT distribution or public download path. A source-built
  clean-environment and hosted-container walkthrough can be verified locally, but it cannot satisfy retrieval of
  published UAT artifacts or independent download verification.
- **Purpose:** Get a new personal user and a self-hosting operator to a first successful vault.
- **Deliverables:** Separate installation and first-use guides for supported personal clients and hosted evaluation.
- **Acceptance criteria:** Include prerequisites, verified download/build steps, first vault, backup/key safety and
  next steps; omit unsupported paths and distinguish evaluation from production.
- **Verification:** Follow each guide from a clean environment with the published UAT artifacts.
- **Evidence:** Implementation in progress. Separate personal and hosted quick starts are being reconciled against
  `make build`, `make web`, `make hosted-smoke`, and the existing UAT release-candidate instructions.
  2026-12-21: Added [quick-starts.md](quick-starts.md) with separate personal-client and hosted-evaluation paths,
  source-build and container prerequisites, first-vault backup and key-loss guidance, UAT/platform limits and cleanup
  steps. `make build` passed; `make verify-release` passed. A clean-copy build at
  `/tmp/foreversafe-task107-clean` passed `make build`, `make verify-release` and `make web`; the rebuilt static server
  returned HTTP 200 for `/` with pinned CSP and integrity-related security headers. `make hosted-smoke` passed after
  starting the existing Podman machine, including container startup, account provisioning, vault create/read,
  hosted restart, PostgreSQL dump/restore and readiness failure/recovery. The existing unsigned UAT
  `release-candidates/uat-task102` passed `make verify-release-candidate`; it was reported as unsigned and not
  authenticated by checksums. A Python relative-link check passed for the README and TASK-105 to TASK-107 documents.
  **Blocked final acceptance:** no public UAT download path or approved artifact publication exists (TASK-104), so
  the guide cannot yet be verified against a clean user retrieving and checking independently published artifacts.

### TASK-108: Document configuration and deployment
- **Status:** complete
- **Depends on:** TASK-105, TASK-100
- **Purpose:** Provide operators an authoritative configuration reference.
- **Deliverables:** Reference of actual flags, environment/configuration, defaults, validation, secrets and deployment
  variants, including example configuration without real credentials.
- **Acceptance criteria:** Cover static and hosted servers separately, persistence, identity, network/TLS and
  limitations; every documented option maps to implemented behavior.
- **Verification:** Compare reference against configuration parsing; exercise representative startup and failure cases.
- **Evidence:** 2026-12-21. Added [configuration.md](configuration.md) and linked it from [server.md](server.md) and
  the README. The reference maps every static flag and hosted flag/environment variable to its implementation,
  including defaults, validation, precedence, TLS/network limitations, persistence, secret handling and container
  volumes. It separates static and hosted startup behavior and records the smoke and bootstrap commands.
  `go test -count=1 ./cmd/foreversafe-hosted ./cmd/foreversafe-server ./internal/webserver ./test` passed.
  Executable checks confirmed missing hosted DSN exits 2 with `postgres DSN is required`, a non-loopback static bind
  is rejected without `-allow-remote`, and a missing static root fails explicitly. Relative Markdown link checks
  passed across TASK-105 through TASK-108 documentation.

### TASK-109: Document operations and recovery
- **Status:** complete
- **Depends on:** TASK-105, TASK-100
- **Purpose:** Enable day-2 administration without implying unsupported service recovery.
- **Deliverables:** Deployment, backup/restore, upgrades/rollback, monitoring, troubleshooting and incident runbooks.
- **Acceptance criteria:** Separate server backups from client key recovery, include restore fencing and data-loss
  boundaries, and state which operator targets and exercises are still unverified.
- **Verification:** Walk through supported backup/restore and failure scenarios against the evaluation deployment.
- **Evidence:** 2026-12-21. Added [operations.md](operations.md) and linked it from the README. The runbook separates
  static deployment, PostgreSQL backup/restore, restore fencing and client key/vault recovery; it includes
  monitoring, incident, upgrade/rollback and troubleshooting procedures without claiming unverified RPO/RTO or
  hosted key-reset capability. `make recovery-exercise` passed. `go test -count=1 ./internal/hosted ./test` passed.
  `make hosted-smoke` passed after starting Podman, covering container startup, account provisioning, vault
  create/read, hosted restart, PostgreSQL dump/restore, PostgreSQL readiness loss and readiness recovery.
  All relative Markdown links in README and `docs/*.md` resolve.

### TASK-110: Reconcile security and development documentation
- **Status:** complete
- **Depends on:** TASK-105, TASK-102
- **Purpose:** Eliminate stale claims and support safe development and distribution.
- **Deliverables:** Updated README, security guidance and desktop development guide, linked to the team documentation.
- **Acceptance criteria:** Replace contradictory hosted and template claims with verified status; document the
  disclosure route and unresolved security/production gates without duplicating the onboarding or release runbooks.
- **Verification:** Check links, commands and claims against the actual build, tests and release evidence.
- **Evidence:** 2026-12-21. Reconciled [README.md](../README.md), [security.md](security.md) and
  [desktop/README.md](../desktop/README.md) against implemented hosted, desktop and release evidence. The README now
  labels hosted design documents as draft or evaluation-only instead of claiming they are unimplemented wholesale,
  security documentation has an explicit private disclosure boundary and unresolved production gates, and the desktop
  guide states UAT/signing and native-runtime limits. Contradictory claims for an independently audited or
  production-hosted service were removed.
  Verification passed `make verify-release`; `go test -count=1 ./test ./desktop ./test/browser` passed, including the
  browser suite. All README and documentation relative links resolve.

### TASK-111: Validate the complete documentation set
- **Status:** complete
- **Depends on:** TASK-106, TASK-107, TASK-108, TASK-109, TASK-110, TASK-115, TASK-116, TASK-117
- **Purpose:** Ensure docs remain navigable, consistent and reproducible before they are hosted.
- **Deliverables:** Documentation review and corrections, with evidence of end-to-end walkthroughs.
- **Acceptance criteria:** Links resolve; supported quick starts, team onboarding and configuration examples run from
  clean setups; architecture and release runbooks match the implementation and verified processes. UAT, trust,
  platform and recovery limitations are consistent across entry points.
- **Verification:** Run documentation checks and record each walkthrough, environment and outcome.
- **Evidence:** 2026-12-21. Available validation passed: all 25 README/`docs/*.md`/desktop README entry files have
  resolving relative links; `make build` passed and `make verify-release` passed. The reconciled README, security,
  desktop, product, quick-start, configuration and operations entry points consistently label UAT, unaudited status,
  hosted evaluation limits and unverified platforms. TASK-115, TASK-116 and TASK-117 now supply the architecture guide,
  team onboarding guide and maintainer release runbook, removing those earlier document blockers.
  Final repository validation added a 28-file relative-link check; `make build`, `make verify-release`, focused
  vault/sync/auth/authorization/hosted/API/server/desktop/test suites and
  `make verify-release-candidate CANDIDATE=release-candidates/uat-task102` passed. The existing candidate verification
  confirmed all artifact checksums and retained the expected unsigned-UAT warning.
- **Notes:** TASK-104 is intentionally outside this completion. End-user published-download retrieval and
  independent verification are deferred to the maintainer's UAT exercise after publication is arranged. TASK-107 retains
  source-build and local-candidate verification evidence and does not claim a public download was exercised.

### TASK-112: Define website and publishing approach
- **Status:** complete
- **Depends on:** TASK-111
- **Purpose:** Choose a maintainable website and documentation publishing approach after the product docs stabilize.
- **Deliverables:** Site map, source-of-truth and build approach, release/download integration and deployment proposal.
- **Acceptance criteria:** Identify hosting/domain, license and publishing authorization decisions; define accessibility,
  security, privacy, versioning and unavailable-release behavior without inventing public URLs.
- **Verification:** Review proposal against actual docs and artifact sources; obtain decisions that block implementation.
- **Evidence:** 2026-12-21. Added [website-approach.md](website-approach.md) with a static dependency-free
  `website/` source, the existing pinned WDS assets, a modern cloud-native WDS visual direction, a page map, Markdown
  source-of-truth, release/download behavior, accessibility, privacy and versioning. The proposal explicitly targets
  Cloudflare Pages with static `website/dist/` output, no Pages Functions or server-side runtime, preview/production
  separation and proposed `_headers` security controls.
  External decisions remain explicit and unresolved: domain, provider authorization, public repository URL, license,
  publication approver, analytics/privacy choice, support/disclosure channel and platform publication scope. No public
  URL or hosting provider has been invented.

### TASK-113: Build the product website
- **Status:** complete
- **Depends on:** TASK-112
- **Purpose:** Give visitors an accessible product, documentation and download experience.
- **Deliverables:** Website separate from the vault client, using the approved documentation source and verified release
  metadata; include overview, quick-start navigation, limitations and platform availability.
- **Acceptance criteria:** Local build works; documentation navigation and download links point to real approved
  artifacts or clearly show unavailable; no vault functionality or credentials are added to the marketing site.
- **Verification:** Site build, link and accessibility checks, responsive browser smoke tests and claim review.
- **Evidence:** 2026-12-21. Added the static source under [website/](../website/) with a modern WDS-based home,
  product, downloads, documentation and security page; responsive CSS; external theme-toggle module; and a
  Cloudflare Pages-compatible build. Added `make website` and `make website-check`, plus
  [test/website_test.go](../test/website_test.go). `make website-check` built `website/dist/`, verified local links and
  produced WDS assets and `_headers`. The focused Go website test passed. A local HTTP preview returned 200 for the
  home, product, downloads, docs, security, WDS CSS and app module. A real-browser CDP smoke also loaded every page and
  found the expected title and H1; no vault runtime or hosted API was added.
  Maintainer and contributor documentation now also covers local website editing, WDS-safe updates, Cloudflare Pages
  preview/production settings, static-output verification and rollback.

### TASK-114: Publish and validate the website
- **Status:** planned
- **Depends on:** TASK-113, TASK-104
- **Purpose:** Make the website and its documentation/download links available through an approved hosting path.
- **Deliverables:** Deployment configuration and publishing procedure with security headers, HTTPS and rollback.
- **Acceptance criteria:** Publication is authorized, release links and hashes match actual artifacts, unavailable
  platforms are labelled, and security/status language remains accurate.
- **Verification:** Test the deployed site, HTTPS, docs navigation, downloads, hashes and rollback; record the URL and evidence.
- **Evidence:** Not yet implemented.

### TASK-115: Document the internal architecture
- **Status:** complete
- **Depends on:** TASK-105
- **Purpose:** Help a new engineer understand how the system is structured and where changes belong.
- **Deliverables:** A maintainable architecture guide and repository map linking to existing format, API and security
  references rather than duplicating their specifications.
- **Acceptance criteria:** Describe the CLI, browser/Wasm worker, desktop wrapper, static and hosted services, storage
  and their interactions; trace representative local and hosted data flows and identify trust boundaries. Distinguish
  implemented behavior from design or unsupported paths and explain where to find tests and generated code.
- **Verification:** Trace each described component and flow against source and tests; check links and review the guide
  from a new team member's perspective.
- **Evidence:** 2026-12-21. Added [architecture.md](architecture.md) with system-context, local data-flow and hosted
  data-flow/trust-boundary diagrams; a repository map for entry points, libraries, APIs, web/desktop assets, tests and
  automation; representative source/test paths; storage boundaries; and explicit unsupported or unverified claims.
  Linked the guide from [README.md](../README.md). Verification passed `make build`, `make verify-release`,
  architecture relative-link checks, and focused tests for CLI, hosted service, static server, vault API, auth,
  authorization, hosted store and desktop components.

### TASK-116: Create a team onboarding guide
- **Status:** complete
- **Depends on:** TASK-105, TASK-115
- **Purpose:** Let a new team member set up, run, test and change the project confidently.
- **Deliverables:** Contributor onboarding covering prerequisites, clean setup, development workflow, build and test
  commands, generated assets, browser/desktop debugging, review expectations and links to the architecture.
- **Acceptance criteria:** Document actual platform and dependency requirements, the WDS and integrity-pin workflow,
  test selection and how to find relevant code; include a small representative change-and-test walkthrough.
- **Verification:** Follow the guide from a clean environment and record command outcomes and any platform limitations.
- **Evidence:** 2026-12-21. Added [contributing.md](contributing.md) covering clean prerequisites and setup, repository
  orientation, the architecture link, focused and full test selection, WDS canonical-update and no-edit rules,
  browser/CDP debugging, desktop/Wails debugging and platform limits, hosted/Podman smoke setup, HTTP/API generation,
  a representative change-and-test walkthrough, and review expectations.
  Verification passed onboarding guide relative-link checks, `make build`, `make verify-release`, representative
  `internal/vault`, `internal/hosted`, `api/vaultapi` and browser test commands. The environment has Node v26,
  Go 1.27.1 on darwin/arm64 and Podman installed. Native Windows, Linux and Intel-macOS runtime limitations remain
  recorded rather than inferred.

### TASK-117: Create a maintainer release runbook
- **Status:** complete
- **Depends on:** TASK-104, TASK-105
- **Purpose:** Enable team members to prepare and handle releases consistently without bypassing security gates.
- **Deliverables:** A step-by-step maintainer runbook linked to the release process and
  [release-security.md](release-security.md), with roles, prerequisites and evidence to retain.
- **Acceptance criteria:** Cover version/tag selection, release candidate builds, tests, artifact provenance and
  verification, approvals, publication, post-release checks, rollback and compromised-release response. Distinguish
  UAT from production and mark signing, access or independent-review steps that remain externally blocked; do not
  include secrets or claim that checksums alone authenticate artifacts.
- **Verification:** Walk through the actual supported release or a non-publishing rehearsal; check commands and gates
  against the release implementation and record any steps requiring external access.
- **Evidence:** 2026-12-21. Added [release-runbook.md](release-runbook.md) and linked it from
  [release-candidates.md](release-candidates.md) and the README. The runbook covers release roles and states,
  version selection, source-candidate build, verification gates, independent verification, UAT versus production
  approval, protected manifest signing, Apple/Authenticode/Linux signing boundaries, publication, post-release checks,
  browser/desktop/hosted rollback and compromised-release response.
  `make verify-release-candidate CANDIDATE=release-candidates/uat-task102` passed and confirmed all candidate checksums,
  with the expected unsigned-UAT warning. The signing script was exercised without a fingerprint and rejected with
  exit 2 plus the explicit no-production-signing message. `make verify-release` passed. Release-runbook relative links
  resolve.

### TASK-118: Publish curated documentation in the website build
- **Status:** complete
- **Depends on:** TASK-113
- **Purpose:** Make maintained guides accessible from the documentation page as rendered HTML.
- **Deliverables:** A static Markdown rendering and navigation pipeline, link validation, focused tests and contributor guidance.
- **Acceptance criteria:**
  - [x] The docs page links to curated rendered guides, including clearly identified draft hosted designs.
  - [x] Links between published documents and their headings resolve; unpublished source links are clearly identified.
  - [x] The maintainer release runbook and phase archives are excluded from public output.
  - [x] Generated pages retain the existing WDS shell and do not require a runtime service.
- **Verification:** Focused website tests and `make website-check` against an isolated output directory; inspect representative generated pages and links.
- **Evidence:** 2026-12-21. The static build renders 23 curated Markdown guides with Goldmark, WDS navigation, draft
  labels and checked inter-document heading links. Existing non-published source targets are explicitly labelled, and
  missing source targets fail the build. The user selected the curated scope excluding the release runbook and phase
  archives. An isolated `WEBSITE_OUT` build passed `make website-check`; renderer and website tests passed with and
  without `-race`; `go vet ./cmd/foreversafe-website-docs` passed. Loopback HTTP checks returned 200 for the index,
  getting-started and draft enrolment pages, and 404 for the excluded runbook. No public deployment was performed.

### TASK-119: Prepare personal and hosted UAT procedure
- **Status:** complete
- **Depends on:** TASK-100, TASK-106
- **Purpose:** Give a tester an actionable procedure for personal vault and hosted enterprise evaluation.
- **Deliverables:** A discoverable UAT procedure with prerequisites, test cases, expected outcomes and evidence capture.
- **Acceptance criteria:**
  - [x] Personal creation, items, backups, recovery and private-key journeys have reproducible steps and expected results.
  - [x] Hosted checks identify prerequisites, destructive operations, limitations and blocked enterprise journeys.
  - [x] The procedure provides a result and sign-off record without implying UAT has been executed.
- **Verification:** Review against the current UI, deployment scripts and guides; check relative links and documentation tests.
- **Evidence:** 2026-12-22. Added [personal and hosted UAT procedure](uat-vaults.md) and README entry, checked UI,
  smoke-script behavior and deployment guidance; relative file links and anchors resolve. `go test ./test -run
  '^TestWebsitePublishesCuratedDocumentation$' -count=1` passed. No manual UAT or hosted smoke was run. The procedure
  identifies missing UI visibility for compartment IDs and independently checks readiness after database restart.

### TASK-095: Add a Windows desktop Make target
- **Status:** complete
- **Depends on:** TASK-028
- **Purpose:** Provide a Windows-native Make entry point for building the Wails desktop application without POSIX shell commands.
- **Deliverables:** A `windows-desktop` target using the existing PowerShell build script and updated build instructions.
- **Acceptance criteria:**
  - [x] `make windows-desktop` runs the Windows PowerShell asset and Wails build flow without invoking the POSIX `desktop` target.
  - [x] Existing `make desktop` behavior is unchanged.
  - [x] The README identifies the platform-specific desktop build targets.
- **Verification:** `make -n windows-desktop`; run `make windows-desktop` on Windows when prerequisites are available.
- **Evidence:** `make -n windows-desktop` expands to the PowerShell build script. On Windows, `make windows-desktop` built `desktop/build/bin/foreversafe.exe`; `go version -m` confirms `GOOS=windows`, `GOARCH=amd64`. The existing `desktop` recipe was unchanged. `git diff --check` passes.
- **Notes:** Reuse `scripts/build-desktop.ps1` with `-BuildOnly`; preserve the existing macOS/Linux target.

### TASK-096: Support Windows web build and server targets
- **Status:** complete
- **Depends on:** TASK-095
- **Purpose:** Let Windows developers build and serve the web client with Make, including traffic inspection through a local proxy.
- **Deliverables:** A Windows `make web` PowerShell path, a working `make run` path, an address override, and updated instructions.
- **Acceptance criteria:**
  - [x] On Windows, `make web` builds Wasm, copies the Go runtime, uses configured WDS or verifies the committed bundle, and refreshes integrity pins.
  - [x] `make run` serves the built app on loopback and accepts an `ADDR` override without changing its default.
  - [x] The macOS/Linux `make web` dependency flow remains unchanged.
  - [x] README and server documentation explain the web commands and proxy-port option.
- **Verification:** Windows dry runs for `make web` and `make run`; run `make web` with a WDS source and check `make run ADDR=127.0.0.1:8081` with an HTTP request.
- **Evidence:** On Windows, `make web` succeeded without an adjacent WDS checkout by verifying and reusing the committed bundle; the configured-source path also completed with a temporary WDS fixture. `make run ADDR=127.0.0.1:8081` returned HTTP 200 for `/` over loopback. The WDS manifest test, PowerShell parsing, Windows and POSIX Make dry runs and `git diff --check` pass.
- **Notes:** Reuse `scripts/build-desktop.ps1` in web-only mode. When the canonical WDS source is missing, verify and reuse the committed bundle; the existing desktop fallback remains unchanged.

### Phase 3 decisions and open questions

### TASK-120: Correct vault creation backup acknowledgement
- **Status:** complete
- **Depends on:** TASK-119
- **Purpose:** Avoid claiming that a vault owner has already saved their key file and passphrase before the creation flow offers save options.
- **Deliverables:** Updated vault creation responsibility wording and a focused regression test.
- **Acceptance criteria:**
- [x] The vault creation checkbox acknowledges regular saving rather than asserting that saving has already occurred.
- [x] The UAT note describes the corrected expectation.
- **Verification:** `go test ./test/browser -run TestVaultCreationOwnerResponsibilityAcknowledgesFutureBackup -count=1` passed.
- **Evidence:** 2026-12-22. Updated [web/index.html](../web/index.html) and [docs/uat-notes.md](uat-notes.md); the browser
regression test verifies the acknowledgement wording and rejects the previous false claim.
- **Notes:** The `create-risk-saved` checkbox remains a required owner-responsibility acknowledgement.

### TASK-121: Show the browser-stored owner key when unlocking
- **Status:** complete
- **Depends on:** TASK-119
- **Purpose:** Make a stored owner key an obvious choice rather than presenting a file picker by default.
- **Deliverables:** Unlock source selection, focused browser coverage, and updated user guidance.
- **Acceptance criteria:**
  - [x] A vault's stored owner key is shown and selected by default; a different key file remains selectable.
  - [x] Vaults without a stored key and private-compartment credentials still require a chosen file.
  - [x] Missing stored keys and invalid credentials surface errors without unlocking.
- **Verification:** Focused browser tests, `make web`, and `make verify-release`.
- **Evidence:** 2026-12-22. `make web` and `make verify-release` passed. `go test ./test/browser -run
  '^(TestCreateAndUnlockFlows|TestRecoveryScreens|TestCompartmentScreensAndLegacyMigration)$' -count=1` passed with a
  real browser. The creation scenario covers stored-key selection, alternate-file success and failure, missing files,
  private-compartment selection and removal of the stored key after opening the form.
- **Notes:** Private-compartment credentials always require a separate chosen file; the owner key is never offered for
  that credential type. No phase rollover was performed.

### TASK-122: Show the signed vault history
- **Status:** complete
- **Depends on:** TASK-119
- **Purpose:** Let owners inspect the existing signed root events without overstating their detail or coverage.
- **Deliverables:** Vault history view, focused browser coverage and user guidance.
- **Acceptance criteria:**
  - [x] Owners can open the current vault's root event history and see event type, sequence and recorded time.
  - [x] The view explains that individual actors and item identities are not recorded, client times are not trusted,
    and private-compartment activity is not a complete part of this history.
  - [x] Scoped users cannot access owner history; errors are visible and history does not remain open after locking.
- **Verification:** Focused browser test, `make web`, and `make verify-release`.
- **Evidence:** 2026-12-22. `make web`, `make verify-release`, and `go test ./test/browser -run
  '^(TestItemScreens|TestCreateAndUnlockFlows|TestCompartmentScreensAndLegacyMigration)$' -count=1` passed.
  The item test was rerun after adding lock-while-open coverage and passed. It exercises root event ordering and
  refresh after a change, secret exclusion, scoped-session UI denial and clearing on close and lock.

### TASK-123: Design enterprise audit access and coverage
- **Status:** ready
- **Depends on:** TASK-122
- **Purpose:** Establish a safe, implementable operator activity trail for organization administrators and auditors.
- **Deliverables:** Inventory of current hosted event coverage and role handling; design and session-sized implementation
  tasks for the audit trail and access controls.
- **Acceptance criteria:**
  - [ ] Identify which changes are durably recorded and gaps in actor, object, action, time and failure semantics.
  - [ ] Define role provisioning, authorization, event confidentiality, retention and audit-view access logging.
  - [ ] Refine TASK-124 and TASK-125 against the design without claiming existing history is complete.
- **Verification:** Trace existing hosted stores, identity and API wiring; document concrete evidence and decisions.
- **Evidence:** Not yet implemented.
- **Notes:** Existing hosted security events record some writes, but organization role enforcement and an operator audit
  endpoint are not wired. The owner-only compartment audit is not an organization-wide activity log.
  `ListSecurityEventsContext` currently does not map the persisted `RecordedAt` field into returned events.

### TASK-124: Record durable enterprise activity
- **Status:** planned
- **Depends on:** TASK-123
- **Purpose:** Record the agreed hosted changes with actor, object, action and time, without secret values.
- **Acceptance criteria:** Durable and accurately described coverage, retention and failure behavior; tests include
  restart, accepted and denied operations and secret exclusion.
- **Verification:** Focused hosted storage and integration tests as defined by TASK-123.
- **Evidence:** Not yet implemented.

### TASK-125: Expose the enterprise operator audit view
- **Status:** planned
- **Depends on:** TASK-123, TASK-124
- **Purpose:** Let active organization administrators and auditors inspect the hosted activity trail.
- **Acceptance criteria:** Role-protected and audited access, pagination, clear coverage and historical limitations,
  and end-to-end API and UI behavior without exposing secret values.
- **Verification:** Focused authorization, API and browser tests as defined by TASK-123.
- **Evidence:** Not yet implemented.

### TASK-126: Record useful encrypted root-history details
- **Status:** complete
- **Depends on:** TASK-122
- **Purpose:** Show what changed in open compartments without storing item values in history.
- **Acceptance criteria:**
  - [x] Future item creation, update, removal, rename and moves and compartment creation and rename retain the
    names and IDs needed to explain the action, in encrypted content only, bound to the corresponding root event.
  - [x] Existing events without recorded detail remain explicitly undetailed; no historical detail is fabricated.
  - [x] History survives reopen and deletion, contains no item values, and rejects invalid metadata.
  - [x] The vault UI displays details and explains coverage, compatibility and timestamp limitations.
- **Verification:** Focused vault/app tests, browser tests, `make web`, and `make verify-release`.
- **Evidence:** 2026-12-22. `make web`, `make verify-release`, and `go test ./... -count=1` passed, including
  real-browser history, item and compartment flows and desktop bundle checks. The new vault tests verify encrypted
  detail persistence across reload and removal, value exclusion, invalid-detail rejection and atomic failed writes.
  The desktop bundle was synchronized after the initial broader run found stale generated assets.
- **Notes:** User chose encrypted names and permits a versioned upgrade. Private-compartment events are separate and
  need TASK-127; hosted operator coverage remains TASK-123–125.

### TASK-127: Detail private-compartment activity
- **Status:** ready
- **Depends on:** TASK-126
- **Purpose:** Extend encrypted activity detail to separately protected private-compartment event chains.
- **Acceptance criteria:** Private metadata remains inside its compartment trust boundary, is retained atomically with
  scoped and owner writes, and is displayed only to authorized users; legacy and checkpoint gaps are explicit.
- **Verification:** Focused scoped/owner storage, authorization, compatibility and browser tests.
- **Evidence:** Not yet implemented.

### TASK-128: Clarify recovery contact keys and navigation
- **Status:** complete
- **Depends on:** none
- **Purpose:** Make recovery contact key creation, compatible formats and navigation discoverable.
- **Acceptance criteria:**
  - [x] Navigation groups recovery contact actions separately and names key generation clearly.
  - [x] Both recovery-contact forms link to actionable in-app and CLI guidance without losing form data merely by viewing it.
  - [x] Guidance and validation distinguish ForeverSafe ML-KEM keys from incompatible SSH keys and explain safe custody
    and independent fingerprint confirmation.
  - [x] User and UAT documentation reflect the flow; existing recovery and key-generation behavior remains intact.
- **Verification:** Focused create/contact browser tests, `make web`, and `make verify-release`.
- **Evidence:** 2026-12-22. `go test ./test/browser -run 'Test(CreateAndUnlockFlows|ContactScreens)$' -count=1`
  passed with real browser coverage of navigation, guidance, draft retention, SSH-key errors and valid contact keys.
  `make web` and `make verify-release` passed. Desktop embedded assets were synchronized; focused desktop bundle,
  CLI key-generation and website documentation tests passed.
- **Notes:** `ssh-keygen` does not generate compatible recovery keys. The link to the key-generation screen explicitly
  warns that leaving a form may discard unsaved entries; viewing the guidance alone retains them.

### TASK-129: Make web/wds the canonical design system
- **Status:** complete
- **Depends on:** none
- **Purpose:** Use one checked-in WDS source for the app and website, removing duplicate and sibling-repository inputs.
- **Deliverables:** Simplified build/update workflows, manifest checks, release provenance and maintained documentation.
- **Acceptance criteria:**
  - [x] App builds and website builds use `web/wds` directly as their sole WDS source.
  - [x] The duplicate runtime snapshot, source-version lock and implicit sibling WDS paths are removed from active
    build inputs.
  - [x] Intentional WDS edits remain hash-checked and application assets remain integrity-pinned.
  - [x] Maintained developer, server and website documentation describes the canonical source and update workflow.
- **Verification:** Focused WDS manifest and release tests; `make web`, `make verify-release`, `make website-check`;
  search active sources for obsolete WDS paths; `git diff --check`.
- **Evidence:** 2026-12-24. `make wds-update` and `make web` passed; `make verify-release` passed after restoring
  generated Wasm and index outputs. `go test ./test/browser -run 'Test(WDSManifest|WDSIsCSPSafe)$' -count=1` and
  `go test ./test -run '^TestReleaseCandidateFiles$' -count=1` passed. `make website-check` built the site and its
  local-link validation passed using temporary Windows shell wrappers for `zip` and `python3`. The PowerShell build
  script parsed, updated shell scripts passed `bash -n`, and `git diff --check` passed. The browser-driven WDS
  component test could not run because this Node environment has no global `WebSocket`; WDS assets themselves were
  unchanged. Active build and maintained-doc references use the canonical path; old-path mentions remain only in the
  archived Phase 1 evidence and existing UAT candidate provenance.

### TASK-130: Add free CI and UAT release workflows
- **Status:** complete
- **Depends on:** TASK-129
- **Purpose:** Make pull-request quality and security checks repeatable, and prepare traceable SemVer UAT candidates
  without claiming production signing or publication authority.
- **Deliverables:** Required CI and security workflows, scheduled/push/PR ZAP scanning, Dependabot configuration,
  and a SemVer-tagged draft prerelease workflow; directly related contributor/release documentation.
- **Acceptance criteria:**
  - [x] Pull requests and pushes to `main` run race-enabled Go tests with a coverage report, lint, reproducible web
    and release-pin checks, website checks, and builds.
  - [x] Free checks include Go vulnerability scanning, secret scanning, dependency update PRs and workflow linting;
    no arbitrary coverage threshold or paid service is required.
  - [x] ZAP runs against the Compose service on pull requests, pushes to `main`, and a schedule, with read-only
    workflow permissions and an uploaded report.
  - [x] Strict SemVer `v` tags build and verify a UAT candidate, create an SBOM/checksum set and provenance where
    supported, and create only a draft prerelease; signing/public production claims remain gated.
  - [x] Third-party workflow actions are pinned to immutable commit SHAs, and documentation names checks and
    repository settings that cannot be enforced by workflow files.
  - [x] Findings from the vulnerability scan are remediated: Go is pinned to 1.27.5, pgx is upgraded to 5.9.2,
    and the committed browser Wasm and integrity pins are regenerated from that toolchain.
- **Verification:** `actionlint`; `govulncheck ./...`; Gitleaks; `make verify-release`; focused race/coverage and
  package tests; `go build ./...`; `go mod tidy -diff`; `go mod verify`; SemVer acceptance/rejection examples;
  `git diff --check`.
- **Evidence:** 2026-12-24. `actionlint` passed all workflow YAML; Go module tidy/checksum validation passed;
  `govulncheck ./...` reported no vulnerabilities with the pinned Go 1.27.5 toolchain. The initial scan found
  standard-library advisories fixed in Go 1.27.5 and reachable `pgx` SQL injection fixed in v5.9.2; `go.mod` and
  checksums were updated, and the browser Wasm, integrity pins and embedded desktop Wasm were regenerated/synchronized.
  `make verify-release`, `go build ./...`, the desktop bundle test, race-enabled core package tests with coverage
  (76.6% combined for pin/crypto/vault), and hosted tests excluding PostgreSQL-dependent cases passed. Gitleaks
  passed after exact fingerprints were added for three synthetic test-data findings; changes to those findings
  surface again. `go mod tidy -diff`, `go mod verify`, SemVer positive/negative cases and `git diff --check` passed.
  The full hosted suite could not run locally because Docker Desktop is unavailable; its three database tests failed
  to connect. `make lint` ran `go vet ./...` successfully but the repository's POSIX `GOOS=js GOARCH=wasm` shell
  assignment is not valid in this Windows Make environment. CI/release jobs provision PostgreSQL and use Ubuntu,
  Node 22 and Chrome; their first GitHub-hosted run remains pending.
- **Notes:** Production signing identities, license/distribution authority and platform launch gates remain external.
  Branch protection, tag protection and required status checks must be enabled in repository settings. Release
  provenance is attested in a separate permission-scoped job for public repositories; private repositories still
  receive a draft UAT candidate but may not have free artifact attestations available.

### TASK-131: Fix ShellCheck warning in ZAP workflow
- **Status:** complete
- **Depends on:** none
- **Purpose:** Keep the ZAP workflow's generated database password available to Compose without triggering ShellCheck SC2155.
- **Deliverables:** Corrected shell assignment/export in `.github/workflows/zap-baseline.yaml`.
- **Acceptance criteria:**
  - [x] The password is assigned separately from export and remains available to `docker compose`.
  - [x] Workflow lint and shell syntax checks pass.
- **Verification:** `actionlint -color .github/workflows/zap-baseline.yaml`; Bash syntax check of the start-app script; `git diff --check`.
- **Evidence:** 2026-12-24: `actionlint -color .github/workflows/zap-baseline.yaml`, Git Bash syntax check, exported-password behavior check and `git diff --check` passed. ShellCheck is not installed locally; the reported SC2155 pattern is eliminated by separating assignment and export.

### TASK-132: Align generated bundle verification with its build host
- **Status:** in-progress
- **Depends on:** none
- **Purpose:** Avoid false generated-bundle failures caused by Windows and Linux producing different WASM bytes, while still checking the committed bundle against its canonical Windows build.
- **Deliverables:** A Windows bundle-verification CI job, Linux test setup that uses the committed bundle, normalized WASM build flags, exact Go toolchain pin in CI, and regenerated WASM and integrity pin.
- **Acceptance criteria:**
  - [x] Both web build paths disable embedded VCS metadata and linker build IDs for WASM; Windows auto-selects the `go.mod` toolchain and Ubuntu uses Go 1.27.5 explicitly.
  - [x] CI does not compare a Linux WASM build against the Windows-generated checked-in bundle; Linux desktop tests consume the committed bundle.
  - [ ] The Windows CI job rebuilds the web bundle without generated drift using the same auto-selected toolchain and byte-preserving checkout.
  - [ ] CI browser tests launch the Google Chrome executable verified by the workflow.
  - [x] Release-pin verification passes with the final build flags.
- **Verification:** Run `scripts/build-desktop.ps1 -WebOnly` twice; confirm the WDS manifest under CRLF-configured Git; `make verify-release`; `actionlint -color .github/workflows/ci.yaml`; CI Windows generated-bundle and Ubuntu browser checks; `git -c core.whitespace=cr-at-eol diff --check`.
- **Evidence:** 2026-12-24: CI run 51568497966 confirmed Windows/Ubuntu WASM output differs. Run 51570445372 showed the Windows job used setup-go's installed toolchain while the checked-in asset was built with Go's auto-selected module toolchain; it also converted WDS files to CRLF, failing `TestWDSManifest`. Ubuntu browser tests used automatic discovery (which checks Edge before Chrome) and exited during startup. The job now bootstraps Go 1.27.0 then explicitly selects the `go.mod` Go 1.27.5 toolchain, preserves `.go` and `web/` bytes through `.gitattributes`, and exports the validated Chrome path for tests. A simulated Windows checkout with `core.autocrlf=true` passes `TestWDSManifest` and produces the committed WASM hash `0096640B...1BF39B99`. Local bundle, pin and workflow checks pass; hosted checks remain to be rerun.

## Carried-over tasks from earlier phases

### TASK-014: Windows file locking
- **Status:** complete
- **Depends on:** none
- **Purpose:** Complete cross-platform exclusive read-modify-write locking for local vault files.
- **Acceptance criteria:**
  - [x] `lock` is implemented with `LockFileEx` (via `golang.org/x/sys/windows`) and covered by the concurrent-writer test on Windows.
- **Verification:** `go test -race -count=1 ./internal/storage -run 'Test(FileContract|WindowsLockIsExclusive|WindowsLockTimesOut)$'`; `GOOS=windows GOARCH=amd64 go build ./...`.
- **Evidence:** 2026-12-21: On Windows/amd64, the race-enabled file contract (including 12 concurrent writers), lock exclusivity and timeout tests pass; `go build ./...` for Windows/amd64 passes. `go vet ./...` and `gofmt -l .` pass. The full `go test -count=1 ./...` still hits unrelated environment/platform failures: Node lacks `globalThis.crypto`/`WebSocket`, PostgreSQL is unavailable, and a separate storage permissions assertion expects Unix mode bits. `make lint` assumes a POSIX shell and its WebAssembly vet step also fails in this Go 1.27 Windows toolchain; these do not affect TASK-014's Windows lock tests.
- **Notes:** Decisions: (1) the lock target is a stable `<vault>.lock` file, so locking remains sound while the vault file is atomically replaced; (2) Unix `Flock` behavior is unchanged; unsupported platforms still return `ErrLockUnsupported`; (3) `golang.org/x/sys` moved from indirect to a direct dependency because Windows locking uses it; (4) Windows byte-range locking follows the existing 10-second timeout contract.

## Decisions (Phase 4)

- 2026-12-21: Archive Phase 3 as requested, retaining deferred tasks and production gates. Close adoption gaps before
  final documentation; create the product website after the documentation is validated. Rollover is not a release.
- 2026-12-21: Preserve completed Phase 1 carry-over task blocks in the Phase 3 archive and update their links; TASK-014
  remains live here. The original Phase 3 archive header was updated to reflect rollover.
- 2026-12-24: Make `web/wds` the canonical source for both app and website. Keep the SHA-256 manifest as a review gate,
  but remove the duplicate copy and external checkout/update mechanism.
- 2026-12-24: Add free CI/security workflows and SemVer draft UAT releases. Pin Go 1.27.5 and upgrade pgx to 5.9.2
  after vulnerability scanning found reachable advisories; keep provenance separate from source-executing build steps.
- 2026-12-24: Keep the generated ZAP database password exported for Compose, with assignment separated from export
  to satisfy ShellCheck SC2155.
- 2026-12-24: Disable Go VCS stamping and linker build IDs for generated WASM, and explicitly select Go 1.27.5
  in CI. Verify generated bundle bytes on the canonical Windows build host because the same Go version emits
  different WASM bytes on Linux. Preserve WDS bytes and source line endings across Windows checkouts; set the
  browser executable explicitly in CI rather than relying on discovery order.

## Risks and open questions

- Hosting domain/provider, distribution location, supported platform matrix, license, audience and publication authority
  need confirmation before the relevant publishing tasks. No hosting or release has been authorized by this plan.
- Hosted service composition, configuration and provisioning need TASK-095 verification before deployment work is scoped.
  Other implementation gaps discovered there may require additional tasks before final documentation.
- Real signing certificates, Windows runners and operator infrastructure may require external access. TASK-064 is
  deferred until launch readiness, but remains mandatory before the production security claim it gates.
- Browser delivery is controlled by its origin; neither TLS nor same-page pins protect against a hostile origin.
  Existing independent review, signing, recovery and operator target gates remain in the
  [Phase 3 archive](phases/phase-3-hosted-enterprise-vault.md#phase-3-acceptance-and-security-gates).
- Decisions and assumptions from Phase 3 remain in its [archive](phases/phase-3-hosted-enterprise-vault.md#decisions-phase-3);
  phase rollover does not resolve them.

## Progress

- **Current task:** TASK-132 — align generated bundle verification with its build host.
- **Next task:** TASK-132 — confirm Windows bundle and Ubuntu browser CI checks pass.
- **Last updated:** 2026-12-24
