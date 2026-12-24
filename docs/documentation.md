# Documentation structure

This document is the map for ForeverSafe documentation. It defines audiences, ownership, canonical sources,
status labels and migration work. The [project specification](spec.md) is the plan of record; implementation and
verified tests describe current behavior. [simple.md](../simple.md) is background and not a canonical specification.

## Audiences and journeys

| Audience | Goal | Canonical public entry points | Supporting evidence |
|---|---|---|---|
| Personal user | Evaluate or use the local vault | [Getting started](getting-started.md), [user guide](user-guide.md), [security and architecture](security.md) | Browser tests and the desktop runtime matrix |
| Collaborator | Understand sharing and recovery concepts | [User guide](user-guide.md), [format](format.md), [hosted API design](hosted-api.md) | Hosted implementation and tests |
| Administrator or operator | Run or recover the static or hosted evaluation | [Server and deployment guide](server.md), [hosted configuration example](hosted-config.example.env), [operations and controls](operational-controls.md) | Hosted smoke script and container configuration |
| Contributor | Build, test and change the project | [README](../README.md), [browser test guide](browser-tests.md), [Wasm API](wasm-api.md), [specification](spec.md) | Source, tests and generated code |
| Maintainer | Build, verify, approve and publish releases | [Release candidates](release-candidates.md), [release and update security](release-security.md), [current specification](spec.md) | Release scripts and candidate evidence |

The five audiences are intentionally separate. Personal guidance must not expose operator configuration. Team
guidance must not imply public availability or production readiness that the evidence does not establish.

## Documentation ownership

- **README owner:** contributors maintain the repository-level summary and development entry points.
- **User documentation owner:** a product or documentation reviewer owns the getting-started and user journeys.
- **Operator documentation owner:** hosted-service maintainers own server, configuration, deployment and recovery
  guidance.
- **Technical specification owner:** the format and threat-model maintainers own protocol and residual-risk claims.
- **Release owner:** maintainers owning the selected signing identities own release and publication guidance.
- **Project plan owner:** maintainers update [docs/spec.md](spec.md); completed phase documents are immutable history.

Until a named team owns these areas, ownership is held by the maintainer responsible for the relevant change.

## Canonical sources

Use the following precedence for statements about current behavior:

1. Executable source and tests.
2. The relevant OpenAPI contract for HTTP interfaces.
3. The current implemented behavior guide: for example [server.md](server.md), [security.md](security.md),
   [format.md](format.md) or [desktop-runtime-matrix.md](desktop-runtime-matrix.md).
4. The project specification and archived phase evidence.
5. Design documents, which are non-canonical for current implementation unless explicitly labelled implemented.

The source of truth for HTTP contracts is `api/*/openapi.yaml` and generated code. The canonical contracts are:

- [base API components](../api/baseapi/base.openapi.yaml)
- [authentication API](../api/authapi/openapi.yaml)
- [hosted vault API](../api/vaultapi/openapi.yaml)

Some contract headers or descriptions still pre-date the implemented service. Their current implementation status
must be reconciled against source and tests in TASK-110 and must not be inferred from the description alone.

The canonical local format is [format.md](format.md). The threat model in [threat-model.md](threat-model.md) separates
implemented controls from design controls. [item-objects.md](item-objects.md) defines hosted object naming and encoding
when it is supported by implementation; it is not an implementation claim by itself.

## Status labels

Every documentation page that states behavior should make its status visible:

- **Current behavior:** verified by source, focused tests and recorded evidence.
- **Evaluation/UAT:** runnable only under explicit prerequisites or limitations.
- **Draft design:** proposed behavior not established as complete implementation.
- **Historical:** a phase archive or old decision retained for traceability, not a current guide.
- **Blocked:** externally dependent and not claimable until the stated blocker is resolved.

Use this phrase when status is important:

> ForeverSafe is in user acceptance testing and has not been independently audited. Use test data while evaluating it.

Do not describe checksum verification as authentication, present unsigned or ad-hoc-signed builds as production
releases, or state Windows, Linux or hosted production support without runtime evidence.

## Existing-document disposition

| Document | Status | Retain or migrate |
|---|---|---|
| `README.md` | Current repository entry point | Retain; reconcile hosted claims and link this map and future team guides |
| `docs/getting-started.md` | Current personal UAT guide | Retain; migrate a concise quick start later if the website is built |
| `docs/user-guide.md` | Current personal behavior | Retain; split hosted/collaborator details only if evidence diverges |
| `docs/security.md` | Current technical overview | Retain; add architecture links when TASK-115 is complete |
| `docs/format.md` | Canonical local and protocol format | Retain; keep implementation status labels with the format |
| `docs/threat-model.md` | Canonical risk and residual-risk reference | Retain; preserve explicit design-control labels |
| `docs/wasm-api.md` | Implemented API reference | Retain; reconcile examples in TASK-110 |
| `docs/server.md` | Current static and hosted operator guide | Retain; split detailed hosted configuration in TASK-108 |
| `docs/desktop-runtime-matrix.md` | Recorded runtime evidence | Retain; update only from native platform runs |
| `docs/browser-tests.md` | Current contributor test guide | Retain under contributor documentation |
| `docs/release-candidates.md` | Current UAT build evidence | Retain; link publication work from TASK-104 |
| `docs/release-security.md` | Canonical release-control design and procedure | Retain; signing remains blocked where evidence says so |
| `docs/operational-controls.md` | Draft-to-evaluation control guidance | Relabel and reconcile with actual health, backup and metrics behavior in TASK-109 |
| `docs/authorization.md`, `docs/enrolment.md`, `docs/sync.md`, `docs/hosted-api.md`, `docs/item-objects.md` | Phase 3 design | Retain as design references; clearly link implemented and incomplete areas; do not present as operating guides |
| `docs/phases/*.md` | Immutable historical records | Keep; update only links or factual corrections |
| `docs/spec.md` | Current plan | Retain; use as the index for current work and completed phases |
| `desktop/README.md` | Wails template text | Replace or redirect in TASK-110 |

## Migration plan

TASK-106 and later documentation tasks should:

1. Keep the existing Markdown files with repository-relative links and no separate wiki.
2. Create separate public personal, operator and team sections rather than duplicating content.
3. Move contradictory hosted claims to the evidence-backed status labels above.
4. Add quick starts only after their artifacts and commands have been exercised.
5. Add an architecture guide and contributor onboarding before a public team navigation entry.
6. Add operations, configuration and release runbooks only after the implementation evidence is complete.
7. Add a link validation check before the documentation set is hosted.

## Website source and publication boundary

The Markdown files in `docs/` remain the canonical documentation source. The separate static site in `website/`
renders a curated selection of guides and labelled draft designs. The list is maintained in
`cmd/foreversafe-website-docs/main.go`; the maintainer release runbook and phase archives are excluded. Publication
and deployment remain separate from the local build and from the vault client.

The website may publish:

- personal UAT status and getting-started information;
- the implemented/evaluation server and container journey;
- security, format and trust-boundary summaries;
- approved UAT download metadata and clearly unavailable platforms;
- a concise architecture and contributor entry that has been reviewed.

The website should not publish unreviewed team-only internals, private identities or secrets, draft implementation
details as implemented behavior, or production/security claims beyond recorded evidence. Phase 3 design documents
can be linked as "draft" only after their status is reconciled. Public publication of the complete maintainer
release runbook is a separate authorization decision and should occur only after TASK-117 and TASK-111 pass.

## Documentation verification

Before a page is published, verify:

- all relative links resolve;
- the title and status match the implementation;
- API claims link to the applicable OpenAPI contract;
- operator examples contain no credentials;
- UAT, unsigned-artifact and platform limitations are visible;
- source, test and specification evidence is linked rather than duplicated.

The documentation structure task is complete when this map is reviewed against TASK-095, TASK-100 and TASK-102 and
the migration sequence is actionable for TASK-106 onward.
