# Website and publishing approach

This proposal defines the maintainable website source, structure and publishing boundary for FutureSafe. It is a plan,
not a built or publicly hosted website.

## Recommendation

Use a separate, dependency-free static website in `website/` that is deployable to Cloudflare Pages:

- plain HTML, CSS and JavaScript;
- the checked-in WDS runtime in `third_party/wds` as the component source;
- a small repository build script that renders/organizes maintained Markdown documentation;
- no React, Node framework, database or vault JavaScript runtime;
- no hosted API, authentication or vault session in the marketing site;
- no public URL or hosting provider until external authorization is recorded.
- Cloudflare Pages as the target platform, using static `dist/` output and no Pages Functions or server-side runtime.

This is the smallest fit for the repository: it preserves the existing WDS visual language, keeps docs next to source,
avoids framework supply-chain overhead and produces a static artifact that can be reviewed and deployed atomically.

## Cloud-native look and feel

The visual direction should feel modern and cloud-native while remaining clearly a WDS implementation:

- compact top navigation and clear product/architecture hierarchy;
- restrained neutral surfaces with WDS brand and info tokens;
- responsive grid and card layouts using WDS classes and components;
- concise operational diagrams and status badges rather than decorative illustration;
- dark/light theme support from WDS tokens;
- one strong product/CTA band and a short capability comparison;
- no claims of production readiness, certification or independent audit.

Use only WDS components and tokens. Reuse existing WDS buttons, badges, cards, navigation, tables and icons. Do not
fork WDS or add ad-hoc colors, spacing or radii. If a marketing-specific variant is required, add it to the canonical
WDS repository and docs gallery, then vendor the reviewed result.

## Source of truth

The website source should be:

| Source | Use |
|---|---|
| `README.md` | Short repository/product entry point |
| `docs/product-overview.md` | Personal versus hosted comparison |
| `docs/getting-started.md`, `docs/user-guide.md` | Personal user journeys |
| `docs/quick-starts.md` | Source and evaluation quick starts |
| `docs/configuration.md`, `docs/operations.md` | Operator and deployment journeys |
| `docs/security.md`, `docs/threat-model.md` | Security status and trust boundaries |
| `docs/architecture.md`, `docs/contributing.md` | Maintainer/contributor journeys |
| `release-candidates/` | Verified local UAT candidate metadata, after publication approval |

Draft documents such as `docs/authorization.md`, `docs/enrolment.md`, `docs/sync.md` and `docs/hosted-api.md` must not
appear as operating guides. If published, label them "Draft design" and link to their implementation status.

The Markdown files remain canonical. The website build should copy or render them, not become a second hand-maintained
documentation source.

## Proposed directory

```text
website/
  index.html
  docs/
  assets/
  wds/
  scripts/
    build.sh
    validate-links.js
  dist/
```

`website/dist/` is the only publishable build output. `website/wds/` must be generated or copied from
`third_party/wds`, never edited directly.

Add a repository Make target:

```make
website:
  ./website/scripts/build.sh
```

Suggested verification targets:

```make
website-check:
  ./website/scripts/build.sh
  ./website/scripts/check-links.sh
```

The exact build language can remain shell and Node; there is no need for an application framework. The website build
must fail if a referenced document or local asset is missing.

## Site map

1. **Home**
   - one-sentence product outcome;
   - UAT/unaudited status;
   - personal and hosted evaluation choices;
   - primary paths to Getting started and Documentation.
2. **Product**
   - personal and hosted comparison;
   - ownership, encryption, identity and key-loss boundaries;
   - metadata and availability limitations.
3. **Getting started**
   - personal first-vault path;
   - hosted evaluation path;
   - visible unsupported/platform limitations.
4. **Downloads**
   - source-build and release-candidate status;
   - platform matrix;
   - approved UAT downloads when a TASK-104 publication authority exists;
   - unavailable platforms shown as unavailable, not omitted.
5. **Documentation**
   - user;
   - operator;
   - contributor;
   - maintainer/release;
   - security and format references.
6. **Security**
   - UAT/unaudit status;
   - trust boundaries;
   - disclosure route;
   - external signing and independent-review gates.
7. **Community or repository**
   - source repository link only after a public repository/organization decision;
   - no invented social or support channels.

Keep the marketing site separate from the vault UI. Never add vault creation, key entry, passphrase entry or session
authentication to `website/`.

## Release and download integration

Until release publication is approved, downloads should state "Not published" and point to source-build instructions.
Do not invent a public URL or fabricate a release.

The approved build metadata should come from:

- `provenance/provenance.txt`;
- `provenance/platform-matrix.md`;
- `artifacts/SHA256SUMS`;
- optional platform signature/provenance files;
- the release runbook and release-security evidence.

The website build must:

- fail on missing approved artifact metadata;
- label unsigned and ad-hoc-signed artifacts UAT;
- not present SHA-256 by itself as source authentication;
- show unavailable platforms explicitly;
- omit Windows and native desktop claims until runtime evidence exists;
- preserve UAT and unaudited status beside download controls.

## Accessibility

The site should meet:

- semantic HTML and heading hierarchy;
- visible keyboard focus;
- skip navigation;
- no keyboard traps;
- text contrast meeting WCAG AA;
- responsive reflow without clipped controls;
- accessible status and error text;
- reduced-motion support;
- meaningful link names and image alternatives.

Use WDS components and browser behavior, but add automated HTML/link checks and manual keyboard/screen-reader review.
The browser test suite is not a substitute for manual accessibility review.

## Security and privacy

The deployed site must:

- use HTTPS and HSTS after the hosting/domain is approved;
- serve strict CSP and frame denial;
- serve no vault credentials or application session cookies;
- use no analytics or tracking by default;
- disclose any first-party analytics before implementation;
- deploy atomically and retain rollback;
- publish only source-controlled, reviewed content;
- avoid server-side secrets in build output;
- avoid invented download/telemetry identifiers.

The static site itself should not expose the existing hosted API or personal vault runtime. If hosted API documentation
is published, link to the canonical OpenAPI contract and keep it labeled current/evaluation/draft where applicable.

## Versioning

Build the website without a client-side version assumption:

- documentation links use stable paths;
- release metadata is linked to exact candidate labels;
- source and hosted status are visible in-page;
- old documentation versions are not presented until a versioning/build process exists;
- replace or retire public pages atomically.

## Build and deployment proposal

### Cloudflare Pages target

Cloudflare Pages should receive only `website/dist/`. The repository should not depend on Pages Functions,
Cloudflare Workers, KV, Durable Objects, an application database or an origin server.

Recommended Pages configuration:

- framework preset: `None`;
- build command: `make website`;
- build output directory: `website/dist`;
- root directory: repository root;
- production branch: to be approved;
- preview deployments: enabled for pull requests or branch previews;
- compatibility: no Node application server in the final runtime.

The build output may include a Cloudflare-compatible `_headers` file for:

- `Content-Security-Policy`;
- `Strict-Transport-Security`;
- `X-Content-Type-Options: nosniff`;
- `Referrer-Policy: no-referrer`;
- `Permissions-Policy`;
- frame denial.

Keep CSP compatible with the static WDS assets and no inline script. If a theme script is needed, it must be an
external module or a CSP exception reviewed with the implementation.

Cloudflare Pages preview deployments remain pre-production. They must not publish signed UAT or production claims,
release credentials or unreviewed artifacts. Production promotion requires the same release evidence and approvals as
TASK-114.

Phase 1: local static build

1. vendor WDS under `website/wds/` from `third_party/wds`;
2. build a static HTML output;
3. copy reviewed Markdown-rendered pages;
4. generate navigation and documentation links;
5. validate links, HTML and accessibility-critical markup;
6. run browser smoke tests over local HTTPS or loopback.

Phase 2: authorized deployment

1. approve domain/provider and publication authority;
2. add the deployment target and environment configuration;
3. set HTTPS, HSTS and security headers;
4. publish the complete `dist/` directory atomically;
5. verify documentation links and release metadata;
6. retain rollback artifacts.

### Cloudflare Pages maintenance

Future maintainers update the website by editing source under `website/`, running `make website-check`, reviewing
desktop/mobile and keyboard behavior, obtaining publication approval and promoting an approved static deployment.
They should never edit `website/dist/`, `website/wds/` or `third_party/wds` as feature work.

For an existing Cloudflare Pages project, retain the project settings, build command and output directory above.
Use preview deployments for source review and the production/approved promotion path for public release. Verify headers,
routes and the complete WDS asset tree after every promotion.

No public URL will be added until TASK-114 and external publication authorization complete.

## Decisions required

The following remain external and must not be inferred:

- hosting domain and provider;
- publication authority and approver;
- public repository/organization URL;
- license text and distribution terms;
- whether GPG/manifest or platform signatures are publicly bundled;
- which platforms are first published;
- analytics and privacy choices;
- public support/security disclosure channel;
- whether raw Markdown or rendered HTML is served for technical docs.

Until the domain and authority exist, the site can be developed and smoke-tested locally only.

## Verification plan

Before TASK-113 implementation:

- confirm every source link in this proposal resolves;
- confirm WDS assets can be copied from `third_party/wds`;
- confirm no framework or hosted runtime is required;
- confirm candidate/download behavior remains unavailable or UAT-labelled;
- confirm all planned pages have a maintained source.

At TASK-113 implementation, verify:

- local build completes;
- HTML and Markdown links resolve;
- WDS/CSP assets load;
- responsive and keyboard navigation passes;
- no secrets or vault entry fields exist;
- unavailable artifact/platform states are visible;
- status and audit wording matches the specification.
