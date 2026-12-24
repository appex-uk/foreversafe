# Release candidates

Build a UAT release candidate from the current source and the checked-in WDS snapshot:

```sh
make release-candidate
```

Set an explicit label/version when needed:

```sh
OUT=release-candidates/uat-20261221 ./scripts/build-release.sh uat-20261221
```

The recipe rebuilds the pinned web bundle, native binaries, cross-built CLI binaries and the macOS app when
running on macOS/arm64. If Podman is available and the engine is running, it also builds and saves hosted and static
container images. It does not publish or sign artifacts and it never changes UAT status to production.

Every candidate includes:

- `artifacts/SHA256SUMS`
- `provenance/provenance.txt`
- `provenance/platform-matrix.md`
- `provenance/host.txt`
- `provenance/go-env.txt`
- `provenance/container-status.txt` when containers are unavailable

Verify checksums independently:

```sh
make verify-release-candidate CANDIDATE=release-candidates/uat-20261221
```

Windows artifacts are cross-build checks only. A Windows runtime and TASK-014 storage test are required before
Windows support may be claimed. macOS artifacts are ad-hoc-signed local builds until a protected production signing
identity and notarization workflow exist. Container availability is recorded explicitly rather than inferred.

## SemVer-tagged UAT candidates

Pushing a tag in `vMAJOR.MINOR.PATCH` form (optionally with valid SemVer prerelease or build metadata) starts
`.github/workflows/release.yaml`. The workflow runs the repository test, lint, website and browser-pin gates, builds
the candidate, adds an SPDX SBOM and checksums, and creates a GitHub **draft prerelease** labelled UAT. Numeric
prerelease identifiers with leading zeroes are rejected. The draft is not published automatically.

For public repositories, GitHub artifact provenance is also attached to the candidate assets. The provenance step is
skipped for private repositories where the free GitHub attestation capability may not be available. Neither the
attestation nor checksums sign the desktop application or authorize production publication. Signing, license,
distribution, platform-runtime and independent-review gates remain unchanged; review [`release-security.md`](release-security.md)
and the [maintainer runbook](release-runbook.md) before publishing.

Maintainers preparing or reheating a release should follow the
[Maintainer release runbook](release-runbook.md).
