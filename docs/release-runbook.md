# Maintainer release runbook

This runbook is for maintainers preparing a traceable UAT release or a later authorized production release. It
does not bypass signing, platform runtime, independent review or publication gates.

Read [Release candidates](release-candidates.md) and [Release and update security](release-security.md) first.
Release and verification scripts are implemented; signing identities and publication authorization are external.

## Roles

| Role | Responsibility |
|---|---|
| Release owner | Selects scope and candidate label, coordinates approvals and retains evidence |
| Builder | Runs the untrusted build and produces candidate provenance |
| Independent verifier | Checks checksums and provenance outside the build session |
| Signing approver | Reviews identity and authorizes protected signing |
| Publisher | Publishes only authorized artifacts and release metadata |
| Security reviewer | Reviews browser origin, signing, compromise and independent-review gates |
| Incident responder | Withdraws artifacts and coordinates compromise or rollback response |

No role should be able to both introduce untrusted source and hold a production signing key in the same build path.
The approved roles and identities must be supplied through the organization's workflow; this repository does not infer
an owner or public distribution authority.

## Release states

- **Source build:** reproducible local build, not release-authenticated.
- **UAT candidate:** a local or traceable candidate with explicit UAT provenance and unsupported-platform labels.
- **Signed UAT manifest:** a UAT candidate with a reviewed detached signature over `SHA256SUMS`.
- **Production candidate:** reserved only after all launch gates, signing identities and independent review pass.
- **Published:** removed from source-only status only after an approved distribution path and link verification.

An unsigned or ad-hoc-signed artifact remains UAT. SHA-256 integrity checks detect accidental changes but do not
authenticate the source or publisher.

## Prerequisites

Before starting:

- source tree reviewed and test scope identified;
- Go toolchain is the version in `go.mod`;
- `web/wds` is the canonical checked-in Web Design System source;
- macOS signing/notarization credentials are not mixed into ordinary build jobs;
- Windows runtime runner is available if Windows support is being claimed;
- container runtime is available if container artifacts are required;
- signing key fingerprint and protected signing environment are supplied externally;
- publication destination and domain/authority are approved;
- license/distribution authority is resolved.

No license file or public publication authority is confirmed in the workspace.

The GitHub workflow builds a **draft UAT prerelease** for a valid SemVer `v` tag. Protect `v*` tags and require the
CI, security, workflow-lint and ZAP checks on `main` in repository rulesets/branch protection before treating these
workflows as release gates. Those settings are outside the repository. Review the draft, its SBOM, checksums and
provenance; do not publish it as production or infer platform support from cross-builds.

## 1. Select a release label

Use an explicit, unique candidate label. UAT labels should not imply a stable or production version.

```sh
OUT=release-candidates/uat-20261221 ./scripts/build-release.sh uat-20261221
```

The default label is `uat-YYYYMMDD-HHMMSS`.

Record before building:

- label and candidate path;
- source commit or explicit `not-a-git-repository`;
- build host and architecture;
- tool versions;
- UAT or production target;
- selected platforms;
- excluded platforms and external gates.

Do not change the label after artifact verification begins unless the candidate directory and evidence are rebuilt.

## 2. Build in an untrusted build environment

Run:

```sh
make release-candidate
```

The script:

- rebuilds the pinned web bundle;
- builds native host binaries;
- cross-builds linux/amd64 and windows/amd64 CLI binaries;
- builds the macOS app on macOS/arm64;
- creates a web archive;
- optionally builds and saves container images;
- creates host, tool and WDS provenance;
- verifies the browser pins;
- generates `artifacts/SHA256SUMS`.

The build environment must supply no production private signing key. Container output is optional and recorded as
unavailable when the runtime or engine is not running.

For a desktop launch smoke on macOS:

- build `ForeverSafe.app`;
- verify `codesign --verify --deep --strict`;
- launch the app for a short smoke;
- terminate it and retain the launch log.

Do not interpret an ad-hoc macOS signature or a cross-build as platform support or production signing.

## 3. Run verification gates

Run repository-native release checks:

```sh
make verify-release
make verify-release-candidate CANDIDATE=release-candidates/uat-20261221
make hosted-verification
make recovery-exercise
```

Run `make hosted-verification` only for a hosted candidate or hosted gate. It repeats auth, authorization, history,
sync, storage, browser, desktop, recovery and release pin checks. It does not verify external standby/RPO/RTO or real
signing credentials.

At minimum, retain:

- build command and output;
- `provenance/provenance.txt`;
- `provenance/platform-matrix.md`;
- `provenance/host.txt`;
- `provenance/go-env.txt`;
- `artifacts/SHA256SUMS`;
- browser and package verification output;
- test/race/recovery evidence;
- container status;
- any blocked or skipped platform checks.

## 4. Independent verification

An independent verifier should:

1. obtain the candidate through a separate trusted path;
2. check `provenance/provenance.txt`;
3. run `make verify-release-candidate CANDIDATE=...`;
4. compare artifact hashes with the independent manifest copy;
5. confirm unsupported or untested platforms are labelled;
6. confirm the browser pins and any app launch evidence;
7. reject an unsigned candidate if production authentication was implied.

The independent verifier should not rely on one build log or on a hash file supplied with no separate trust anchor.

## 5. Approve UAT or production

For UAT:

- approve only the candidate label and evaluation audience;
- keep Windows and other unsupported platforms explicitly unavailable;
- retain unsigned or ad-hoc signature warnings;
- do not claim independent audit or production readiness.

For production:

- satisfy the independent security review gate;
- supply approved macOS, Authenticode and/or Linux signing identities;
- pass native runtime evidence for every claimed platform;
- complete external distribution and license decisions;
- establish protected build and signing workflows;
- publish browser TLS/HSTS and atomic-publishing controls;
- define publication rollback and compromise procedures.

TASK-103 signing and external launch gates remain blocked until a real approved identity exists.

## 6. Sign the manifest

Signing is optional for UAT and not simulated by the script.

In an approved protected signing environment:

```sh
export FOREVERSAFE_SIGNING_KEY_FINGERPRINT='<approved-reviewed-fingerprint>'
make sign-release-candidate CANDIDATE=release-candidates/uat-20261221
```

The script refuses to run when:

- no `FOREVERSAFE_SIGNING_KEY_FINGERPRINT` is supplied;
- GPG is unavailable;
- the approved secret key is unavailable;
- the candidate label or files are incomplete.

The script signs `artifacts/SHA256SUMS` with an armored detached GPG signature and exports the public key. Distribute:

- `artifacts/SHA256SUMS`;
- `artifacts/SHA256SUMS.asc`;
- `provenance/signing-public.asc`;
- `provenance/signing.txt`;
- candidate provenance.

This manifest signature does not replace Apple, Authenticode or Linux package signing. Never treat a checksum manifest
as authentication by itself.

In the protected environment, independently verify:

```sh
make verify-release-candidate CANDIDATE=release-candidates/uat-20261221
```

Platform signing:

- macOS: Apple signing identity, nested-code verification, notarization and stapling;
- Windows: approved Authenticode certificate and `signtool verify /pa`;
- Linux: approved package or repository signing mechanism.

## 7. Publish

Publication is not authorized by the build script. The publisher must confirm:

- destination and domain ownership;
- TLS certificate and HSTS controls;
- license/distribution authority;
- artifact availability for claimed platforms;
- UAT status wording;
- unsigned/platform-limited warnings;
- checksums and signatures;
- atomic browser publication;
- rollback access;
- no embedded secret or credential.

Publish the complete candidate and provenance as a unit. Never publish one platform or signature while leaving the
supporting manifest or public key at another trust source.

For browser publication:

1. build and verify a pinned `web/` bundle;
2. deploy the whole directory atomically;
3. verify HTTPS and HSTS;
4. verify CSP, COOP, COEP, CORP and `X-Content-Type-Options`;
5. compare the served startup manifest with the published candidate;
6. test the download, docs and hash links;
7. retain the previous bundle for rollback.

The browser origin can replace all in-page controls. HTTPS and in-page pins do not establish trust against a malicious
origin administrator or deployment pipeline.

### Cloudflare Pages website publication

The product website has its own static publication path. It must not use Pages Functions, Workers, KV, Durable Objects,
an application database or an origin server.

Before the first approved deployment, configure the Cloudflare Pages project only after domain and account authority
is recorded:

- framework preset: `None`;
- root directory: repository root;
- build command: `make website`;
- build output directory: `website/dist`;
- production branch: approved maintainer branch;
- preview deployments: enabled only for reviewed source branches or pull requests.

Do not add Cloudflare API credentials or account secrets to the repository. Configure project access and deployment
credentials in the approved Cloudflare account and protected CI environment.

For a local or approved direct-upload rehearsal:

```sh
make website-check
python3 -m http.server 18083 --directory website/dist
```

Inspect every page at loopback, then prepare the complete `website/dist/` directory for the authorized Pages project.
Do not upload individual files or `website/` source; upload/build only the static output.

Before promotion:

1. verify `make website-check` passes;
2. verify the WDS files exist under `dist/wds/`;
3. verify `_headers` is included and visible at the deployed origin;
4. verify HTTPS and HSTS;
5. verify CSP, frame denial, `nosniff`, referrer and permissions headers;
6. test `/`, `/product/`, `/downloads/`, `/docs/`, `/security/`, `/wds/wds.css` and `/app.js`;
7. confirm no public download link claims a release that has not been approved;
8. confirm UAT, unaudited, unavailable-platform and hosted-evaluation wording;
9. record the project, deployment ID, commit SHA, build command, timestamp and verifier.

Cloudflare Pages preview deployments are not production publication. A preview may be used for visual and responsive
review, but it must not be sent to users as a UAT or production release source.

For production promotion, use the project approval/review environment rather than manually changing DNS or publishing
from an unreviewed branch. Do not publish if the build is missing an expected page, WDS asset or `_headers` rule.

Website rollback in Cloudflare Pages:

1. identify the last known-good deployment and commit;
2. promote or roll back to that deployment through the approved Cloudflare project controls;
3. verify the complete static output, headers and navigation after promotion;
4. publish a concise incident or withdrawn-content notice if a public page or status claim was wrong;
5. remove or correct release links before replacing the rest of the site;
6. record the deployment ID, source SHA and rollback evidence.

## 8. Post-release checks

After publication:

- confirm every published link resolves;
- download each claimed artifact from an independent network path;
- verify its checksum;
- verify any manifest/platform signature;
- confirm the platform matrix matches tested behavior;
- confirm UAT and unaudited wording remains visible;
- confirm no unsupported Windows/Linux claims appear;
- test browser startup, pin failures and static headers;
- record release URL, timestamp and verifier;
- archive logs and provenance separately from mutable publication state.

Retain evidence needed for rollback or compromise response.

## 9. Rollback

For browser or static publication:

1. stop future traffic to the affected release;
2. restore the previous complete pinned bundle atomically;
3. verify HSTS/TLS/CSP/pins and hash parity;
4. publish a concise incident or withdrawn-release notice;
5. do not silently merge or roll back vault files.

For desktop:

1. stop or withdraw the affected download;
2. preserve the signed platform artifact and hashes;
3. publish a replacement signed installer or signed update manifest;
4. refuse downgrade unless an independently authorized anti-downgrade decision exists;
5. notify users of any required manual action.

For hosted deployments:

1. preserve database and audit evidence;
2. fence writes if state is uncertain;
3. stop and rollback the application container only after checking migrations;
4. restore database/auth state consistently and advance/repair restore state;
5. verify `/live`, `/ready` and a focused read/write test before resuming.

See [Operations and recovery](operations.md).

## 10. Compromised release

If source, build pipeline, deployment origin or signing identity may be compromised:

1. stop publication and remove affected download links;
2. revoke or suspend the affected signing identity if the platform permits;
3. isolate and inspect build credentials and runners;
4. preserve old keys only as historical verification material;
5. publish a signed compromise notice or other authority-verified notice;
6. name affected labels and artifact hashes;
7. rebuild and re-sign from reviewed source only after credentials and runners are re-established;
8. publish corrected artifacts and link rollback instructions;
9. do not ask users to trust a replacement from the same compromised channel.

If a private signing key is suspected compromised, rotate it through approved platform procedures and verify that
old artifacts remain explicitly bounded to the old key. Never move or commit signing credentials into source control.

## Evidence checklist

Before finalizing a UAT release rehearsal:

- [ ] source revision and dirty state recorded;
- [ ] browser bundle and pins verified;
- [ ] native/hosted/container artifacts listed by actual availability;
- [ ] unsupported platforms remain labeled UAT/build-only;
- [ ] independent verifier recorded hashes;
- [ ] signing status explicit;
- [ ] approval and publication authority explicit;
- [ ] rollback and compromised-release owners assigned;
- [ ] no private key or credential in candidate files;
- [ ] post-release download verification complete if published.
