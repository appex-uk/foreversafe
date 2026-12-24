GO ?= go
WEB ?= web
WDS_SRC ?= ../wds
ADDR ?= 127.0.0.1:8082
LDFLAGS := -s -w
WAILS_VERSION ?= v2.17.2
WAILS ?= $(shell go env GOPATH)/bin/wails

.PHONY: build web wasm wds pin verify-release hosted-verification desktop windows-desktop desktop-assets desktop-dev test recovery-exercise lint run clean

# build compiles the command-line tools into bin/.
build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o bin/fs ./cmd/fs
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o bin/foreversafe-server ./cmd/foreversafe-server
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o bin/foreversafe-hosted ./cmd/foreversafe-hosted
# web assembles everything the server needs in $(WEB)/.
ifeq ($(OS),Windows_NT)
web:
	powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-desktop.ps1 -WebOnly -WdsSource "$(WDS_SRC)"
else
web: wasm wds pin
endif

# wasm builds the browser module and the matching Go runtime shim into $(WEB)/.
wasm:
	mkdir -p $(WEB)
	GOOS=js GOARCH=wasm $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(WEB)/foreversafe.wasm ./cmd/foreversafe-wasm
	cp "$$($(GO) env GOROOT)/lib/wasm/wasm_exec.js" $(WEB)/wasm_exec.js

# wds vendors the pinned WDS input into $(WEB)/wds/ and verifies wds.manifest.
# WDS_SRC defaults to the checked-in third_party/wds snapshot, so clean checkouts need no sibling repository.
wds:
	test -f $(WDS_SRC)/wds.css
	test -f $(WDS_SRC)/wds.js
	test -f $(WDS_SRC)/theme-init.js
	rm -rf $(WEB)/wds
	mkdir -p $(WEB)/wds
	cp $(WDS_SRC)/wds.css $(WDS_SRC)/wds.js $(WDS_SRC)/theme-init.js $(WEB)/wds/
	cp -R $(WDS_SRC)/tokens $(WDS_SRC)/base $(WDS_SRC)/icons $(WDS_SRC)/components $(WEB)/wds/
	find $(WEB)/wds -name .DS_Store -delete
	$(GO) test ./test/browser -run TestVendoredWDSManifest

# wds-update replaces the checked-in snapshot from an explicit canonical checkout.
# Never edit third_party/wds or web/wds directly; update WDS_CANONICAL and run this target.
wds-update:
	test -d $(WDS_CANONICAL)
	test -f $(WDS_CANONICAL)/wds.css
	test -f $(WDS_CANONICAL)/wds.js
	test -f $(WDS_CANONICAL)/theme-init.js
	rm -rf third_party/wds
	mkdir -p third_party/wds
	cp $(WDS_CANONICAL)/wds.css $(WDS_CANONICAL)/wds.js $(WDS_CANONICAL)/theme-init.js third_party/wds/
	cp -R $(WDS_CANONICAL)/tokens $(WDS_CANONICAL)/base $(WDS_CANONICAL)/icons $(WDS_CANONICAL)/components third_party/wds/
	find third_party/wds -name .DS_Store -delete
	$(MAKE) wds WDS_SRC=third_party/wds
	$(GO) test ./test/browser -run TestVendoredWDSManifest -update
	@revision="$$(cd $(WDS_CANONICAL) && git rev-parse HEAD 2>/dev/null || echo unknown)"; \
	status_value="unknown"; \
	if cd $(WDS_CANONICAL) 2>/dev/null && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then \
		if test -z "$$(git status --porcelain)"; then status_value="clean"; else status_value="dirty"; fi; \
	fi; \
	snapshot="$$(sha256sum wds.manifest | awk '{print $$1}')"; \
	printf 'revision=%s\nsnapshot_sha256=%s\nsource=canonical Web Design System\nsnapshot_status=%s\n' "$$revision" "$$snapshot" "$$status_value" > wds.version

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
	$(GO) test ./test/browser -run 'Test(VendoredWDSManifest|CleanBuildWDSInputIsPinned)$$'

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
	powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-desktop.ps1 -BuildOnly -WailsVersion "$(WAILS_VERSION)" -WdsSource "$(WDS_SRC)"

desktop-dev: desktop
	cd desktop && "$(WAILS)" dev -skipbindings

clean:
	rm -rf bin/ $(WEB)/foreversafe.wasm $(WEB)/wasm_exec.js
	rm -rf desktop/build/bin
