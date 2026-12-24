package webtest

import (
	"fmt"
	"os"
	"os/exec"
	"sync"
	"testing"
)

var (
	wasmOnce sync.Once
	wasmDir  string
	wasmErr  error
)

// builtWasm builds the browser module once per test run and returns the directory holding it.
func builtWasm(t *testing.T) string {
	t.Helper()
	wasmOnce.Do(func() {
		wasmDir, wasmErr = os.MkdirTemp("", "foreversafe-wasm-")
		if wasmErr != nil {
			return
		}
		cmd := exec.Command("go", "build", "-o", wasmDir+"/foreversafe.wasm", "../../cmd/foreversafe-wasm")
		cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
		if out, err := cmd.CombinedOutput(); err != nil {
			wasmErr = fmt.Errorf("building the Wasm module: %v\n%s", err, out)
		}
	})
	if wasmErr != nil {
		t.Fatal(wasmErr)
	}
	return wasmDir
}

func TestMain(m *testing.M) {
	code := m.Run()
	if wasmDir != "" {
		os.RemoveAll(wasmDir)
	}
	os.Exit(code)
}
