# UAT release platform matrix

| Artifact | Platform | Status | Evidence |
|---|---|---|---|
| CLI fs/server/hosted | Host native | UAT if smoke-tested | Native help smoke |
| CLI fs/server/hosted | linux/amd64 cross-build | UAT build only | Cross-compiled; not runtime-tested |
| CLI fs/server/hosted | windows/amd64 cross-build | UAT build only | Cross-compiled; Windows lock gate TASK-014 remains required |
| Web tarball | Host OS/arch | UAT if verify-release passes | Pinned and integrity-verified |
| macOS app | darwin/arm64 | UAT only | Ad-hoc-signed local build; no production signing |
| Containers | Linux/runtime-provided | UAT if Podman available | Hosted and static image saves |

No production readiness or signing claim is made.
