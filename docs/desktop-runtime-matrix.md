# Desktop runtime matrix

This matrix records actual runtime evidence, not cross-compiled claims.

| Platform | Runtime evidence | Launch | WebView/Wasm | Local storage | File save/import | Offline |
|---|---|---|---|---|---|---|
| macOS 26.7.3 arm64 | macOS 26.7.3 (Darwin 25.6.0), Wails v2.17.2, built on this host | Tested | Tested | Unit/bundle tests; no independent human UI run recorded | Unit-tested save permissions; native dialog/import UI not human-tested | Browser bundle tests; native network-offline UI not human-tested |
| Windows amd64 | Not runtime-tested | Not claimed | Not claimed | TASK-014 storage gate required | Not claimed | Not claimed |
| Linux amd64/arm64 | Not runtime-tested | Not claimed | Not claimed | Not claimed | Not claimed | Not claimed |

## macOS evidence

Observed on Darwin 25.6.0 / macOS 26.7.3 / arm64:

- `make desktop` built `desktop/build/bin/ForeverSafe.app/Contents/MacOS/foreversafe` with Wails v2.17.2.
- The app binary remained running after launch.
- `go test -count=1 ./test/browser -run 'Test(FullScenarioThroughTheUI|App|VendoredWDSManifest)'` passed.
- Desktop tests cover the pinned bundle, valid Wasm bytes, identical desktop/web Wasm hashes and private file writes.
- Browser e2e coverage tests vault creation, storage, backup and recovery while no external service was used.

## Unsupported or unverified combinations

Windows storage behavior remains blocked at runtime because this host cannot execute Windows binaries. TASK-014,
not this task, owns the Windows lock implementation and Windows runner acceptance. Linux desktop and Intel macOS
runtime behavior are not claimed. Native file-dialog UI and IndexedDB behavior require a human/automation run on the
target platform before publication.
