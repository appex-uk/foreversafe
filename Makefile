GO ?= go
WEB ?= web
ADDR ?= 127.0.0.1:8082
LDFLAGS := -s -w
WAILS_VERSION ?= v2.17.2
WAILS ?= $(shell go env GOPATH)/bin/wails

.PHONY: build web wasm wds wds-update pin verify-release hosted-verification desktop windows-desktop desktop-assets desktop-dev test recovery-exercise lint run clean website website-check

# build compiles the command-line tools into bin/.
build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o bin/fs ./cmd/fs
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o bin/foreversafe-server ./cmd/foreversafe-server
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o bin/foreversafe-hosted ./cmd/foreversafe-hosted
# web assembles everything the server needs in $(WEB)/.
ifeq ($(OS),Windows_NT)
web:
	powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-desktop.ps1 -WebOnly
else
web: wasm wds pin
endif

# wasm builds the browser module and the matching Go runtime shim into $(WEB)/.
wasm:
	mkdir -p $(WEB)
	GOOS=js GOARCH=wasm $(GO) build -trimpath -buildvcs=false -ldflags="$(LDFLAGS) -buildid=" -o $(WEB)/foreversafe.wasm ./cmd/foreversafe-wasm
	cp "$$($(GO) env GOROOT)/lib/wasm/wasm_exec.js" $(WEB)/wasm_exec.js

# wds verifies the canonical WDS files in web/wds against wds.manifest.
wds:
	$(GO) test ./test/browser -run TestWDSManifest

# wds-update records intentional changes to the canonical WDS files in web/wds.
wds-update:
	$(GO) test ./test/browser -run TestWDSManifest -update
	$(MAKE) wds

# pin writes the integrity pins of everything in $(WEB)/ into $(WEB)/index.html. Run it (via make web)
# after any change under $(WEB)/: a stale pin makes the browser refuse the changed file.
pin:
	$(GO) run ./cmd/foreversafe-pin $(WEB)

# verify-release checks the committed browser bundle and the integrity-pinning implementation.
# It does not replace platform signing; see docs/release-security.md.
verify-release:
	$(GO) run ./cmd/foreversafe-pin -check $(WEB)
	$(GO) test ./internal/pin -run TestCheckFindsEveryKindOfDrift
	$(GO) test ./internal/pin -run TestCommittedPinsAreCurrent
	$(GO) test ./test/browser -run 'TestWDSManifest$$'

test:
	$(GO) test -race -count=1 -p 4 ./...

recovery-exercise:
	$(GO) test -race -count=1 ./internal/hosted -run 'Test(RecoveryExerciseCoversEpochFenceAndRepeatedRestore|RestoreFenceBlocksWritesUntilRepair|OldCursorGetsEpochChanged|PostgresRestoreAndRepair)$$'

# hosted-verification repeats the repository checks that provide evidence for TASK-063.
# Production standby, cloud signing and infrastructure RPO/RTO measurements remain separate exercises.
hosted-verification:
	$(GO) test -race -count=1 ./api/... ./internal/auth/... ./internal/authz/... ./internal/heads/... ./internal/hosted/... ./internal/sync/... ./internal/vault/... ./internal/recordchain/... ./test/browser/... ./desktop/...
	make recovery-exercise
	make verify-release

hosted-smoke:
	./scripts/hosted-smoke.sh

release-candidate:
	./scripts/build-release.sh

verify-release-candidate:
	./scripts/verify-release-candidate.sh "$(CANDIDATE)"

sign-release-candidate:
	./scripts/sign-release-candidate.sh "$(CANDIDATE)"

lint:
	$(GO) vet ./...
	GOOS=js GOARCH=wasm $(GO) vet ./cmd/foreversafe-wasm ./internal/...
	test -z "$$(gofmt -l .)"

website:
	./website/scripts/build.sh

website-check: website
	./website/scripts/check.sh

# run serves $(WEB)/ on http://127.0.0.1:8080/ (loopback only).
run: web
	$(GO) run ./cmd/foreversafe-server -root "$(WEB)" -addr "$(ADDR)"

# desktop copies the pinned web bundle into Wails' frontend directory and builds a
# host-native app. Vault operations stay inside foreversafe.wasm; the native bridge
# only saves prepared bytes to a destination chosen in a system dialog.
desktop: web
	@if [ ! -x "$(WAILS)" ]; then go install github.com/wailsapp/wails/v2/cmd/wails@$(WAILS_VERSION); fi
	@mkdir -p desktop/frontend/dist
	rm -rf desktop/frontend/dist/*
	cp -R $(WEB)/. desktop/frontend/dist/
	cd desktop && "$(WAILS)" build -clean -skipbindings

# windows-desktop uses the PowerShell build script for Windows-compatible asset and Wails commands.
windows-desktop:
	powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-desktop.ps1 -BuildOnly -WailsVersion "$(WAILS_VERSION)"

desktop-dev: desktop
	cd desktop && "$(WAILS)" dev -skipbindings

clean:
	rm -rf bin/ $(WEB)/foreversafe.wasm $(WEB)/wasm_exec.js
	rm -rf desktop/build/bin
