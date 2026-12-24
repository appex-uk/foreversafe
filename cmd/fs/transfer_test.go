package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/storage"
	"github.com/appexuk/foreversafe/internal/vault"
)

func TestCopyVerifiedIsByteIdenticalAcrossBackends(t *testing.T) {
	t.Parallel()
	dir, v := newVault(t)
	mustCLI(t, "", "add", "-vault", v, "github_pat", "ghp_xxxxxxxxxxxx")
	original, _ := os.ReadFile(v)

	// A hand-reformatted but valid vault file must be copied as it is, not re-serialised.
	odd := append([]byte("\n"), original...)
	file := storage.File{Path: filepath.Join(dir, "odd.fsv")}
	if err := file.Create(odd); err != nil {
		t.Fatal(err)
	}

	mem1, mem2 := &storage.Memory{}, &storage.Memory{}
	file2 := storage.File{Path: filepath.Join(dir, "copy.fsv")}
	hops := []struct{ src, dst storage.Storage }{{file, mem1}, {mem1, mem2}, {mem2, file2}}
	for i, h := range hops {
		if _, rep, err := copyVerified(h.src, h.dst, nil); err != nil || rep.Length != 2 {
			t.Fatalf("hop %d: %v", i, err)
		}
	}
	if got, _ := file2.Read(); !bytes.Equal(got, odd) {
		t.Fatal("vault differs after file -> memory -> memory -> file")
	}
}

func TestCopyVerifiedRefusesBadVaultsAndNeverOverwrites(t *testing.T) {
	t.Parallel()
	_, v := newVault(t)
	good, _ := os.ReadFile(v)

	tampered := bytes.Clone(good)
	i := bytes.Index(tampered, []byte(`"ciphertext": "`)) + len(`"ciphertext": "`) + 3
	if tampered[i] == 'A' {
		tampered[i] = 'B'
	} else {
		tampered[i] = 'A'
	}
	for name, data := range map[string][]byte{
		"tampered content": tampered,
		"not a vault":      []byte("hello"),
		"empty":            {},
	} {
		src := &storage.Memory{}
		src.Write(data)
		dst := &storage.Memory{}
		if _, _, err := copyVerified(src, dst, nil); err == nil {
			t.Errorf("%s was copied", name)
		}
		if _, err := dst.Read(); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("%s: destination was written (%v)", name, err)
		}
	}

	src, dst := &storage.Memory{}, &storage.Memory{}
	src.Write(good)
	dst.Write([]byte("existing"))
	if _, _, err := copyVerified(src, dst, nil); !errors.Is(err, storage.ErrExists) {
		t.Fatalf("existing destination: %v", err)
	}
	if got, _ := dst.Read(); string(got) != "existing" {
		t.Fatalf("destination changed: %q", got)
	}
	if _, _, err := copyVerified(&storage.Memory{}, dst, nil); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("empty source: %v", err)
	}
}

func TestExportImportCommands(t *testing.T) {
	t.Parallel()
	dir, v := newVault(t)
	mustCLI(t, "", "add", "-vault", v, "github_pat", "ghp_xxxxxxxxxxxx")
	original, _ := os.ReadFile(v)

	backup := filepath.Join(dir, "backup.fsv")
	out := mustCLI(t, "", "export", "-vault", v, "-o", backup)
	if !strings.Contains(out, "Exported") || !strings.Contains(out, "3 of 5") || !strings.Contains(out, "2 signed events") ||
		!strings.Contains(out, "byte-identical") {
		t.Fatalf("export output:\n%s", out)
	}
	if got, _ := os.ReadFile(backup); !bytes.Equal(got, original) {
		t.Fatal("export is not byte-identical")
	}

	// Import elsewhere and use it with the original owner key file.
	restored := filepath.Join(dir, "restored.fsv")
	mustCLI(t, "", "import", "-o", restored, backup)
	if got, _ := os.ReadFile(restored); !bytes.Equal(got, original) {
		t.Fatal("import is not byte-identical")
	}
	key := filepath.Join(dir, "personal.owner.key")
	if got := mustCLI(t, "", "get", "-vault", restored, "-key", key, "github_pat"); got != "ghp_xxxxxxxxxxxx\n" {
		t.Fatalf("restored item = %q", got)
	}
	if _, err := vault.Parse(original); err != nil {
		t.Fatal(err)
	}

	for name, args := range map[string][]string{
		"export over existing": {"export", "-vault", v, "-o", backup},
		"import over existing": {"import", "-o", restored, backup},
		"import missing file":  {"import", "-o", filepath.Join(dir, "x.fsv"), filepath.Join(dir, "nope.fsv")},
		"import a key file":    {"import", "-o", filepath.Join(dir, "y.fsv"), key},
		"export no output":     {"export", "-vault", v},
		"import no source":     {"import", "-o", filepath.Join(dir, "z.fsv")},
	} {
		if _, _, err := runCLI(testPass, "", args...); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for _, n := range []string{"x.fsv", "y.fsv", "z.fsv"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			t.Errorf("%s was created by a refused command", n)
		}
	}
}
