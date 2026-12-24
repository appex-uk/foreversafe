package test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDesktopRuntimeMatrix(t *testing.T) {
	t.Parallel()
	matrix, err := os.ReadFile("../docs/desktop-runtime-matrix.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(matrix)
	for _, required := range []string{
		"macOS",
		"Darwin",
		"arm64",
		"Windows",
		"TASK-014",
		"Not runtime-tested",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("desktop runtime matrix missing %q", required)
		}
	}

	if runtime.GOOS == "darwin" {
		app := filepath.Join("..", "desktop", "build", "bin", "ForeverSafe.app")
		if _, err := os.Stat(app); err != nil {
			t.Skipf("desktop app not built: %v", err)
		}
		out, err := exec.Command("sw_vers").CombinedOutput()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(out), "macOS") {
			t.Fatal("sw_vers did not identify macOS")
		}
	}
}
