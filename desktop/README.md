# Desktop development

ForeverSafe desktop is a Wails wrapper around the pinned browser bundle. Vault cryptography runs in the embedded
Wasm worker; the native bridge only saves prepared bytes through a system file dialog.

Build from the repository root:

```sh
make desktop
```

The desktop target rebuilds the web assets and WDS snapshot, regenerates integrity pins and installs Wails if it is
missing. Runtime prerequisites are platform-specific and must be present before building.

The desktop package is UAT, not a production-signed or notarized release. Do not report a cross-build as native
runtime verification.

The current machine evidence is macOS 26.7.3 / Darwin 25.6.0 / arm64 with Wails v2.17.2. The desktop app builds and
launches on this platform. The release matrix and unverified platform limitations are in
[docs/desktop-runtime-matrix.md](../docs/desktop-runtime-matrix.md).

Windows desktop behavior is not runtime-supported until TASK-014 storage locking passes on a Windows runner. Linux
and Intel-macOS desktop behavior are not claimed until their native runtimes are exercised.
