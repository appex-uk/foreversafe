# ForeverSafe

[![ZAP Baseline Scan](https://github.com/appex-uk/foreversafe/actions/workflows/zap-baseline.yaml/badge.svg)](https://github.com/appex-uk/foreversafe/actions/workflows/zap-baseline.yaml)
[![Security checks](https://github.com/appex-uk/foreversafe/actions/workflows/security.yaml/badge.svg)](https://github.com/appex-uk/foreversafe/actions/workflows/security.yaml)

ForeverSafe stores passwords, notes and documents in an encrypted, portable vault. You normally open it with
your own passphrase-protected key file; optional recovery contacts provide a backup if that key or passphrase is lost.

**Status: user acceptance testing. The software and its cryptography have not been independently audited.**
Use test data while evaluating it; do not rely on it as the sole copy of important information.

## Documentation

For users:

- [Getting started](docs/getting-started.md): open the app, create a vault and save the files you need.
- [User guide](docs/user-guide.md): manage items and backups, set up contacts and recover a vault.
- [Personal and enterprise vault UAT](docs/uat-vaults.md): test procedures, expected outcomes and sign-off record.

For technical readers:

- [Security and architecture overview](docs/security.md): cryptographic design, trust boundaries and limitations.
- [File formats](docs/format.md), [threat model](docs/threat-model.md) and [Wasm API](docs/wasm-api.md).
- [Hosted identity and authorization](docs/authorization.md): identity and authorization design; implementation is evaluation-only and incomplete in areas described by the document.
- [Hosted operational controls](docs/operations.md): backup, restore, health, monitoring and incident boundaries for the evaluation deployment.
- [Hosted enrolment, key loss and recovery](docs/enrolment.md), [offline editing and freshness](docs/sync.md) and [hosted API and storage](docs/hosted-api.md) (contract in [api/](api)): draft hosted-sharing designs; distinguish implemented behavior from unresolved protocol work.
- [Release and update security](docs/release-security.md): browser deployment controls, desktop signing, provenance and compromise response.
- [Project specification](docs/spec.md): the current phase, its decisions and outstanding work, with an index of the archived phases in [docs/phases/](docs/phases).
- [Documentation structure](docs/documentation.md): audience, ownership, canonical sources and the documentation migration plan.
- [Personal and hosted vaults](docs/product-overview.md): workflow, sharing, identity, trust and key-loss comparison.
- [Quick starts](docs/quick-starts.md): separate personal-client and hosted-evaluation first-use paths.
- [Configuration and deployment](docs/configuration.md): static and hosted server options, persistence, secrets and containers.
- [Operations and recovery](docs/operations.md): health, backup, restore fencing, troubleshooting and key recovery boundaries.
- [Internal architecture](docs/architecture.md): system components, repository map, data flows and trust boundaries.
- [Contributor onboarding](docs/contributing.md): setup, test selection, WDS/pins, browser/desktop debugging and review workflow.
- [Maintainer release runbook](docs/release-runbook.md): candidate, signing, publication, rollback and compromise procedures.
- [Website publishing approach](docs/website-approach.md): proposed static/WDS architecture, site map and publication boundary.
- [Static product website](website/): WDS-based Cloudflare Pages-compatible source and local build.

## Development

The interface is HTML and JavaScript with a Go WebAssembly worker; Wails wraps the same interface for desktop use.
The CLI uses the Go vault libraries directly. Vaults in the web and desktop interfaces are stored in the local
browser or WebView profile; a local static server can serve the web interface without storing vaults.

The project requires the Go version in [go.mod](go.mod). The canonical Web Design System for the application and
website lives in `web/wds`; `wds.manifest` verifies its contents. To intentionally update the manifest after changing
those files, run `make wds-update`. To build and serve locally:

```sh
make run
```

Open `http://127.0.0.1:8080/`. `make web` builds the assets without starting the server. For Burp Suite, you can keep
its proxy listener on `127.0.0.1:8080` and run the app server on another local port, for example
`make run ADDR=127.0.0.1:8081`; browse to `http://127.0.0.1:8081/` through the proxy. For a desktop build, install
the platform prerequisites for Wails v2. Run
`make desktop` on macOS or Linux, or `make windows-desktop` on Windows. The Windows target uses PowerShell to rebuild
the web assets and package a Windows app. See the [local server reference](docs/server.md) and [Makefile](Makefile)
for details.

Source is organised under `cmd/` (entry points), `internal/` (vault, crypto and storage), `web/` (interface),
`desktop/` (Wails wrapper), `test/` and `docs/`.
