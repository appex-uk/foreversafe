#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-uat-$(date -u +%Y%m%d-%H%M%S)}"
OUT="${OUT:-release-candidates/$VERSION}"
HOST_OS=$(uname -s)
HOST_ARCH=$(uname -m)
HOST_OS_L=$(printf '%s' "$HOST_OS" | tr '[:upper:]' '[:lower:]')

mkdir -p "$OUT/artifacts" "$OUT/provenance"

echo "Building ForeverSafe $VERSION on $HOST_OS/$HOST_ARCH"

make web
make build
make verify-release
make desktop

cp bin/fs "$OUT/artifacts/foreversafe-fs-${HOST_OS_L}-${HOST_ARCH}"
cp bin/foreversafe-server "$OUT/artifacts/foreversafe-server-${HOST_OS_L}-${HOST_ARCH}"
cp bin/foreversafe-hosted "$OUT/artifacts/foreversafe-hosted-${HOST_OS_L}-${HOST_ARCH}"

for target in linux/amd64 windows/amd64; do
	goos=${target%/*}
	goarch=${target##*/}
	suffix=""
	[ "$goos" = "windows" ] && suffix=".exe"
	CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -ldflags="-s -w" \
		-o "$OUT/artifacts/foreversafe-fs-${goos}-${goarch}${suffix}" ./cmd/fs
	CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -ldflags="-s -w" \
		-o "$OUT/artifacts/foreversafe-server-${goos}-${goarch}${suffix}" ./cmd/foreversafe-server
	CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -ldflags="-s -w" \
		-o "$OUT/artifacts/foreversafe-hosted-${goos}-${goarch}${suffix}" ./cmd/foreversafe-hosted
done

tar -C web -czf "$OUT/artifacts/foreversafe-web-${HOST_OS_L}-${HOST_ARCH}.tar.gz" .

if [ "$HOST_OS" = "Darwin" ] && [ -d desktop/build/bin/ForeverSafe.app ]; then
	tar -C desktop/build/bin -czf "$OUT/artifacts/ForeverSafe-macos-${HOST_ARCH}.app.tar.gz" ForeverSafe.app
	codesign --verify --deep --strict desktop/build/bin/ForeverSafe.app
	app_log="$OUT/provenance/macos-launch.log"
	desktop/build/bin/ForeverSafe.app/Contents/MacOS/foreversafe >"$app_log" 2>&1 &
	app_pid=$!
	sleep 3
	kill -0 "$app_pid"
	kill "$app_pid"
	wait "$app_pid" 2>/dev/null || true
fi

if command -v podman >/dev/null 2>&1 && podman info >/dev/null 2>&1; then
	podman build --target hosted -t "foreversafe-hosted:$VERSION" .
	podman build --target static -t "foreversafe-static:$VERSION" .
	podman save "foreversafe-hosted:$VERSION" | gzip -n >"$OUT/artifacts/foreversafe-hosted-container-$VERSION.tar.gz"
	podman save "foreversafe-static:$VERSION" | gzip -n >"$OUT/artifacts/foreversafe-static-container-$VERSION.tar.gz"
else
	echo "Podman unavailable; container images not built" >"$OUT/provenance/container-status.txt"
fi

"$OUT/artifacts/foreversafe-fs-${HOST_OS_L}-${HOST_ARCH}" -h >/dev/null
"$OUT/artifacts/foreversafe-server-${HOST_OS_L}-${HOST_ARCH}" -h >/dev/null
"$OUT/artifacts/foreversafe-hosted-${HOST_OS_L}-${HOST_ARCH}" -h >/dev/null
make verify-release

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
	source_commit=$(git rev-parse HEAD)
	source_dirty=$(git status --porcelain | test -s /dev/stdin && echo dirty || echo clean)
else
	source_commit="not-a-git-repository"
	source_dirty="unknown"
fi

if command -v wails >/dev/null 2>&1; then
	wails_version=$(wails version 2>/dev/null | head -1 || echo unknown)
elif [ -x "$(go env GOPATH)/bin/wails" ]; then
	wails_version=$("$(go env GOPATH)/bin/wails" version 2>/dev/null | head -1 || echo unknown)
else
	wails_version=unknown
fi

cat >"$OUT/provenance/provenance.txt" <<EOF
label=UAT
source_commit=$source_commit
source_dirty=$source_dirty
host_os=$HOST_OS
host_arch=$HOST_ARCH
go_version=$(go version)
wails_version=$wails_version
EOF

cat >>"$OUT/provenance/provenance.txt" <<EOF
wails_expected=v2.17.2
wds_source=third_party/wds
wds_revision=$(sed -n 's/^revision=//p' wds.version)
wds_snapshot_status=$(sed -n 's/^snapshot_status=//p' wds.version)
windows_support=not-supported-until-TASK-014-passes
linux_desktop_support=not-runtime-tested
production_signing=not-performed
release_manifest_signature=not-performed
EOF

uname -a >"$OUT/provenance/host.txt"
go env GOAMD64 GOARM64 CGO_ENABLED 2>/dev/null >"$OUT/provenance/go-env.txt" || true

cat >"$OUT/provenance/platform-matrix.md" <<'EOF'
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
EOF

cd "$OUT/artifacts"
{
	for artifact in *; do
		[ "$artifact" = "SHA256SUMS" ] && continue
		if command -v shasum >/dev/null 2>&1; then
			shasum -a 256 "$artifact"
		else
			sha256sum "$artifact"
		fi
	done
} >SHA256SUMS
cd ../../..

echo "Release candidate: $OUT"
