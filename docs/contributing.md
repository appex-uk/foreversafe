# Contributor onboarding

This guide gets a new engineer from a clean checkout to a focused, tested change. Start with
[Architecture](architecture.md) for component ownership and trust boundaries.

## Prerequisites

Required for the normal Go and static-web workflow:

- Go 1.27 or the version declared in [go.mod](../go.mod);
- Make;
- Git, for normal source control even though a workspace may be exported without `.git`;
- Node 22 or newer for the browser/CDP test tools;
- a Chrome, Edge, Chromium or Playwright-compatible browser for browser tests.

Optional or platform-specific:

- Wails v2.17.2 for `make desktop`;
- macOS development tools for a native macOS app;
- Podman or Docker-compatible Compose plus `curl` and `openssl` for hosted smoke tests;
- PostgreSQL tools inside the Compose containers for hosted restore smoke checks;
- a Windows runner for TASK-014 and Windows runtime evidence.

Linux and Intel-macOS desktop runtimes are not currently verified. Windows is cross-build-only until its storage and
native UI tests run on Windows. macOS evidence is arm64; it is not proof of Intel-macOS or native mobile behavior.

Use test data and avoid production credentials. The project is UAT and not independently audited.

## Clean setup

From the repository root:

```sh
go version
make build
make verify-release
./bin/fs -h
./bin/foreversafe-server -h
./bin/foreversafe-hosted -h
```

`make build` produces:

- `bin/fs`;
- `bin/foreversafe-server`;
- `bin/foreversafe-hosted`.

`make verify-release` checks the committed browser bundle and pinned WDS assets. It does not create or verify a
production platform signature.

Run the personal client locally:

```sh
make run
```

Open `http://127.0.0.1:8080/`. The static server stores no vault state.

## Repository orientation

Read [Architecture](architecture.md), then find code by responsibility:

- CLI: `cmd/fs/`;
- Wasm/browser bridge: `cmd/foreversafe-wasm/`, `web/`;
- Wails desktop: `desktop/`;
- static server: `cmd/foreversafe-server/`, `internal/webserver/`;
- hosted process: `cmd/foreversafe-hosted/`, `internal/auth/`, `internal/authz/`, `internal/hosted/`;
- vault, crypto and recovery: `internal/vault/`, `internal/crypto/`, `internal/shamir/`, `internal/recordchain/`;
- local storage and heads: `internal/storage/`, `internal/heads/`;
- HTTP contracts: `api/*/openapi.yaml` and generated `api/*/api.gen.go`;
- browser tests: `test/browser/`, `internal/browsertest/`;
- integration/release tests: `test/`, `scripts/`, `Makefile`.

Add or edit package tests next to the implementation. Browser scenarios live in `test/browser/`; desktop tests live in
`desktop/`.

## Development loop

Use a focused test first, then expand only for cross-component risk.

```sh
go test -count=1 ./internal/vault
go test -count=1 ./internal/hosted
go test -count=1 ./test/browser
```

For a package change:

1. Read the adjacent implementation and tests.
2. Add a failing focused test with the smallest relevant behavior.
3. Implement the change.
4. Run the package test.
5. Run its browser, desktop or hosted integration surface if the component crosses those boundaries.
6. Run `make verify-release` after any web asset or pin change.
7. Run broader checks only when required by the task or integration milestone.

The repository broadly uses table-driven Go tests and `t.Parallel()` where independent. Follow the surrounding package
style rather than introducing a new framework.

## Web and WDS workflow

`web/wds` is the canonical Web Design System source for the application and website. Its contents are checked by
`wds.manifest`.

Normal web change:

```sh
make web
make verify-release
make run
```

After any change under `web/`, rerun `make web` and `make verify-release`. The pin target rewrites hashes in
`web/index.html`; stale pins make the browser fail closed.

For intentional WDS updates, edit the canonical files under `web/wds`, then refresh and verify their manifest:

```sh
make wds-update
make web
make verify-release
```

Review all resulting changes:

- `web/wds/`;
- `wds.manifest`;
- `web/index.html`;
- browser manifest/pin tests.

Do not edit generated website assets under `website/dist/wds/` directly.

## Browser debugging

Browser tests use the real static server and pinned asset bundle. They capture CSP violations, network requests,
console output, uncaught exceptions and worker behavior.

Run a focused browser suite:

```sh
go test -count=1 ./test/browser
```

Run the browser suite with one browser or skip explicitly:

```sh
FOREVERSAFE_BROWSER=/path/to/browser go test -count=1 ./test/browser
FOREVERSAFE_BROWSER=off go test -count=1 ./test/browser
```

Browser tests skip with a reason when Node or a browser is unavailable. Read [Browser tests](browser-tests.md) for
the CDP helpers, CSP behavior and download/profile handling.

Debug a browser by launching `make run`, opening the loopback URL and inspecting:

- CSP violations in browser developer tools;
- worker startup and Wasm errors;
- integrity failure banners;
- network requests limited to static and expected API origins;
- download completion, because the browser may not report that a file was saved.

Do not enter test passphrases on an integrity-failed or untrusted origin.

## Desktop debugging

Install Wails prerequisites, then build:

```sh
make desktop
```

The target rebuilds web assets, runs pinning and produces `desktop/build/bin/`. On macOS, the app is an ad-hoc UAT
bundle unless a real signing workflow is supplied.

Native file dialogs live in `desktop/app.go`; cryptography remains in the embedded browser/Wasm bundle. Desktop tests
cover prepared-byte save boundaries and pinned assets, but native dialog and IndexedDB behavior must still be exercised
on the target runtime.

Use [Desktop runtime matrix](desktop-runtime-matrix.md) to determine what a platform claim is allowed to say.

## Hosted and container debugging

Build and smoke-test the hosted evaluation:

```sh
make build
make hosted-smoke
```

The smoke requires Podman or Docker-compatible Compose, plus `curl` and `openssl`. It builds hosted/static containers,
provisions a test account, creates/reads a vault fixture, restarts the hosted process and exercises PostgreSQL
dump/restore and readiness behavior.

The Compose stack is evaluation-only:

- plain HTTP loopback;
- plaintext PostgreSQL on the Compose network;
- external TLS required for public use;
- approved IdP/JWKS required for real identity;
- no production RPO/RTO or external standby exercise.

Inspect [Configuration](configuration.md), [Operations](operations.md) and [Server](server.md) before changing startup,
persistence or deployment behavior.

## Website changes

The product marketing site is separate from the vault application and lives in `website/`. Its static build uses the
checked-in WDS snapshot and the Go Markdown renderer declared in `go.mod`:

```sh
make website
make website-check
```

Edit website templates under `website/` and guide content under `docs/`, not `website/dist/` or vendored WDS files.
The documentation manifest in `cmd/foreversafe-website-docs/main.go` controls the published guides and their
categories; draft hosted designs are labelled. The maintainer release runbook and phase archives are not published.
Links to other unpublished source files appear as text with an explicit notice. The build copies WDS from
`web/wds` and renders the curated guides as static HTML. `website/dist/` is generated and should not be hand-edited.
Set `WEBSITE_OUT` to a new or empty directory when testing without replacing the default output.

For a local preview:

```sh
make website
python3 -m http.server 18083 --directory website/dist
```

Open `http://127.0.0.1:18083/`. Verify the home, product, downloads, docs and security pages. Use the real-browser
CDP helper for a smoke if Node and a browser are available.

Before requesting review:

1. Update maintained source HTML under `website/`;
2. reuse WDS components and tokens; do not add raw colors or competing component styles;
3. keep WDS assets sourced from `web/wds`;
4. run `make website-check` to check generated links and heading fragments;
5. run `go test -count=1 ./cmd/foreversafe-website-docs ./test -run 'Test(RewriteLinks|Website)'`;
6. inspect desktop and mobile widths and keyboard navigation;
7. verify UAT, unaudited, unavailable-platform and draft-hosted labels remain accurate;
8. confirm no vault controls, passphrases, API credentials or analytics IDs were introduced.

The website build does not publish anything. Cloudflare Pages preview or production deployment requires separate
publication authorization and account access; the maintainer runbook defines the release boundary.

## Test selection

Use the smallest reliable check:

| Area | Command |
|---|---|
| One Go package | `go test -count=1 ./internal/vault` |
| Multiple core packages | `go test -count=1 ./internal/auth ./internal/authz ./internal/hosted` |
| Static and hosted binaries | `make build` |
| All Go and integration tests | `make test` |
| Browser bundle and pins | `make verify-release` |
| Browser suite | `go test -count=1 ./test/browser` |
| Desktop bundle tests | `go test -count=1 ./desktop` |
| Hosted verification gate | `make hosted-verification` |
| Restore/recovery gate | `make recovery-exercise` |
| Container smoke | `make hosted-smoke` |
| Release candidate | `make release-candidate` |

`make test` runs the race-enabled repository suite and can take substantially longer. Reserve it for integration
milestones or user-requested full verification, not every small package change.

## Automated checks

Pull requests to `main` and pushes to `main` run the workflows under `.github/workflows/`:

- **CI** rebuilds the checked-in web bundle on Windows and checks for generated drift, then runs the race-enabled Go
  suite with coverage, `make lint`, `make verify-release`, `make website-check` and `make build` on Ubuntu. Go emits
  different WASM bytes across build environments, so the Windows bundle job uses the `go.mod`-selected toolchain
  and preserves repository line endings; Ubuntu tests use the committed bundle instead of comparing a cross-host
  rebuild. Browser tests explicitly use the validated Google Chrome executable. Coverage is reported as an artifact
  and summary; there is no
  arbitrary global minimum. CI uses the Go toolchain pinned in `go.mod` and starts a disposable PostgreSQL service
  for the database integration tests. Dependabot proposes Go patch updates weekly.
- **Security checks** run `govulncheck` against Go code/dependencies, Gitleaks against the checked-out source, and
  `actionlint` against workflow definitions. The security workflow also runs weekly.
- **OWASP ZAP baseline** starts the evaluation Compose service and scans it on pull requests, pushes to `main`, and
  weekly. ZAP is a passive baseline check of the reachable service, not a penetration test or a substitute for
  authenticated/API-specific tests.

Dependabot opens weekly update pull requests for Go modules, GitHub Actions and container images. Workflow actions are
pinned to full commit SHAs; review Dependabot updates as code changes rather than automatically accepting them.

Before relying on these as merge gates, configure repository rulesets/branch protection to require the CI, security,
workflow-lint and ZAP checks on `main`. Protect `v*` tags so only authorized maintainers can trigger release builds.
Those repository-level permissions cannot be enforced by checked-in workflow files alone.

## HTTP and API changes

Edit the relevant contract under `api/*/openapi.yaml`, not generated `api.gen.go`. Run the repository generation
workflow or package-specific generator indicated by `gen-config.yaml`, review generated diffs and run API/controller
tests.

Start at:

- `api/vaultapi/openapi.yaml`;
- `api/vaultapi/controller.go`;
- `api/vaultapi/controller_test.go`;
- `api/vaultapi/handler.go`.

For strict JSON/object behavior, run package and hosted-store tests, because HTTP success alone does not prove storage
or authorization semantics.

## Representative change-and-test walkthrough

Example: change browser copy in `web/app.js`.

1. Edit `web/app.js`.
2. Run `make web`.
3. Run `make verify-release`.
4. Run `go test -count=1 ./test/browser -run TestApp`.
5. Start `make run` and inspect the loopback page and browser console.
6. Stop and record a platform limitation if native behavior was not exercised.

The exact browser test name may vary; use `go test -list` or inspect adjacent test names before selecting it.

Example: change hosted object validation:

1. Add or update a test in `internal/hosted/` or `api/vaultapi/`.
2. Run `go test -count=1 ./internal/hosted` or `go test -count=1 ./api/vaultapi`.
3. Run `make hosted-verification` only if the change crosses auth, authorization, storage or browser boundaries.
4. Update [OpenAPI](../api/vaultapi/openapi.yaml) and [Hosted API](hosted-api.md) status when the contract or
   implementation status changes.

## Review expectations

Before requesting review:

- keep the change limited to one task or one coherent bug;
- include focused tests for the behavior introduced or fixed;
- run the smallest relevant test and the required integration gate;
- rerun `make web` and `make verify-release` for web changes;
- update directly related docs and [spec.md](spec.md);
- do not claim Windows, Linux, Intel-macOS or production signing without native evidence;
- do not claim public publication, hosted production readiness or independent security review;
- remove temporary credentials and test data;
- disclose blocked checks rather than implying they passed.

Security-sensitive changes require extra review of key handling, ciphertext, authorization, restore state and client
delivery. Use [Security and architecture](security.md), [Threat model](threat-model.md) and
[Release and update security](release-security.md).
