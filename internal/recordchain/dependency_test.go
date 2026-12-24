package recordchain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const modulePath = "github.com/appexuk/foreversafe"

type dependencyPackage struct {
	ImportPath string
	Standard   bool
	Imports    []string
}

func inspectLeafDependencies(dir, goos, goarch string, env ...string) error {
	cmd := exec.Command("go", "list", "-deps", "-json", "./internal/enc", "./internal/recordchain")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "GOPROXY=off")
	cmd.Env = append(cmd.Env, env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("go list for %s/%s: %w: %s", goos, goarch, err, strings.TrimSpace(stderr.String()))
	}
	decoder := json.NewDecoder(bytes.NewReader(out))
	var packages []dependencyPackage
	for {
		var pkg dependencyPackage
		if err := decoder.Decode(&pkg); err != nil {
			if err == io.EOF {
				break
			}
			return fmt.Errorf("decode dependency graph: %w", err)
		}
		packages = append(packages, pkg)
	}
	found := map[string]bool{}
	for _, pkg := range packages {
		found[pkg.ImportPath] = true
	}
	for _, root := range []string{modulePath + "/internal/enc", modulePath + "/internal/recordchain"} {
		if !found[root] {
			return fmt.Errorf("dependency graph missing root %s", root)
		}
	}
	return validateLeafDependencies(packages)
}

func validateLeafDependencies(packages []dependencyPackage) error {
	forbidden := []string{
		"crypto/hpke", "crypto/mlkem", "crypto/hkdf", "golang.org/x/crypto",
		modulePath + "/internal/crypto", modulePath + "/internal/vault",
		modulePath + "/internal/app", modulePath + "/internal/shamir",
		modulePath + "/internal/storage",
	}
	allowedModules := map[string]bool{
		modulePath + "/internal/enc":         true,
		modulePath + "/internal/recordchain": true,
		modulePath + "/internal/strictjson":  true,
	}
	allowedRecordchainImports := map[string]bool{
		"bytes": true, "crypto/mldsa": true, "crypto/sha256": true,
		"encoding/binary": true, "encoding/hex": true, "encoding/json": true,
		"errors": true, "fmt": true, "slices": true, "strings": true,
		modulePath + "/internal/enc": true, modulePath + "/internal/strictjson": true,
	}
	for _, pkg := range packages {
		path := strings.TrimPrefix(pkg.ImportPath, "vendor/")
		for _, prefix := range forbidden {
			if path == prefix || strings.HasPrefix(path, prefix+"/") {
				return fmt.Errorf("forbidden dependency %s", pkg.ImportPath)
			}
		}
		if !pkg.Standard && !allowedModules[pkg.ImportPath] {
			return fmt.Errorf("dependency outside allowlist: %s", pkg.ImportPath)
		}
		if pkg.ImportPath == modulePath+"/internal/recordchain" {
			for _, dep := range pkg.Imports {
				if !allowedRecordchainImports[dep] {
					return fmt.Errorf("recordchain direct import outside allowlist: %s", dep)
				}
			}
		}
	}
	return nil
}

func TestDependencyBoundaryRejectsMutations(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		target string
	}{
		{name: "direct forbidden import", target: "internal/recordchain/recordchain.go"},
		{name: "transitive forbidden import", target: "internal/enc/enc.go"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write := func(name, content string) {
				t.Helper()
				path := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write("go.mod", "module "+modulePath+"\n\ngo 1.27\n")
			write("internal/enc/enc.go", "package enc\n")
			write("internal/recordchain/recordchain.go",
				"package recordchain\nimport _ \""+modulePath+"/internal/enc\"\n")
			write("internal/crypto/crypto.go", "package crypto\n")
			if err := inspectLeafDependencies(dir, runtime.GOOS, runtime.GOARCH, "GOWORK=off"); err != nil {
				t.Fatalf("clean fixture rejected: %v", err)
			}
			file := filepath.Join(dir, filepath.FromSlash(tc.target))
			content, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			content = append(content, []byte("import _ \""+modulePath+"/internal/crypto\"\n")...)
			if err := os.WriteFile(file, content, 0o600); err != nil {
				t.Fatal(err)
			}
			err = inspectLeafDependencies(dir, runtime.GOOS, runtime.GOARCH, "GOWORK=off")
			if err == nil || !strings.Contains(err.Error(), modulePath+"/internal/crypto") {
				t.Fatalf("forbidden mutation not reported: %v", err)
			}
		})
	}
}

func TestDependencyBoundaryRejectsMutatedVerifierCopy(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write := func(name string, content []byte) {
		t.Helper()
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", []byte("module "+modulePath+"\n\ngo 1.27\n"))
	for source, dest := range map[string]string{
		".":             "internal/recordchain",
		"../enc":        "internal/enc",
		"../strictjson": "internal/strictjson",
	} {
		entries, err := os.ReadDir(source)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			content, err := os.ReadFile(filepath.Join(source, name))
			if err != nil {
				t.Fatal(err)
			}
			write(filepath.Join(dest, name), content)
		}
	}
	write("internal/crypto/crypto.go", []byte("package crypto\n"))
	if err := inspectLeafDependencies(dir, runtime.GOOS, runtime.GOARCH, "GOWORK=off"); err != nil {
		t.Fatalf("unmodified verifier copy rejected: %v", err)
	}
	write("internal/recordchain/forbidden.go", []byte("package recordchain\nimport _ \""+modulePath+"/internal/crypto\"\n"))
	err := inspectLeafDependencies(dir, runtime.GOOS, runtime.GOARCH, "GOWORK=off")
	if err == nil || !strings.Contains(err.Error(), modulePath+"/internal/crypto") {
		t.Fatalf("mutated verifier copy accepted: %v", err)
	}
}

func TestDependencyBoundaryRejectsForbiddenPrefixes(t *testing.T) {
	t.Parallel()
	for _, path := range []string{
		"crypto/hpke", "crypto/mlkem/subpackage", "crypto/hkdf",
		"golang.org/x/crypto/argon2", "vendor/golang.org/x/crypto/chacha20",
		"github.com/appexuk/foreversafe/internal/crypto/subpackage",
		"github.com/appexuk/foreversafe/internal/vault",
		"github.com/appexuk/foreversafe/internal/app",
		"github.com/appexuk/foreversafe/internal/shamir",
		"github.com/appexuk/foreversafe/internal/storage",
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			if err := validateLeafDependencies([]dependencyPackage{{ImportPath: path, Standard: true}}); err == nil ||
				!strings.Contains(err.Error(), "forbidden dependency") {
				t.Fatalf("accepted forbidden dependency %q", path)
			}
		})
	}
}

func TestDependencyBoundaryEnforcesAllowlists(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		pkg  dependencyPackage
	}{
		{"unapproved module", dependencyPackage{ImportPath: "example.com/other"}},
		{"unapproved first-party package", dependencyPackage{ImportPath: modulePath + "/internal/other"}},
		{"unapproved direct standard import", dependencyPackage{
			ImportPath: modulePath + "/internal/recordchain", Imports: []string{"net/http"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := validateLeafDependencies([]dependencyPackage{tc.pkg})
			if err == nil || !strings.Contains(err.Error(), "outside allowlist") {
				t.Fatalf("unapproved dependency accepted: %v", err)
			}
		})
	}
}

func TestDependencyBoundaryFailsClosedOnGoListError(t *testing.T) {
	t.Parallel()
	if err := inspectLeafDependencies(t.TempDir(), runtime.GOOS, runtime.GOARCH, "GOWORK=off"); err == nil ||
		!strings.Contains(err.Error(), "go list") {
		t.Fatalf("unresolvable graph accepted: %v", err)
	}
}

func TestServiceSafeLeafDependencies(t *testing.T) {
	t.Parallel()

	targets := []struct{ goos, goarch string }{
		{runtime.GOOS, runtime.GOARCH}, {"linux", "amd64"}, {"linux", "arm64"},
		{"darwin", "amd64"}, {"darwin", "arm64"}, {"windows", "amd64"},
		{"windows", "arm64"}, {"js", "wasm"},
	}
	seen := map[string]bool{}
	for _, target := range targets {
		name := target.goos + "/" + target.goarch
		if seen[name] {
			continue
		}
		seen[name] = true
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := inspectLeafDependencies("../..", target.goos, target.goarch); err != nil {
				t.Fatal(err)
			}
		})
	}
}
