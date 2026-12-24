package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/appexuk/foreversafe/internal/vault"
)

// runCLI runs one command as its own "process" with the given passphrase and
// piped value.
func runCLI(pass, value string, args ...string) (string, string, error) {
	e, out, errOut := testEnv(pass)
	e.Value = func(string) ([]byte, error) { return []byte(value), nil }
	err := run(e, args)
	return out.String(), errOut.String(), err
}

func mustCLI(t *testing.T, value string, args ...string) string {
	t.Helper()
	out, errOut, err := runCLI(testPass, value, args...)
	if err != nil {
		t.Fatalf("%v: %v\n%s", args, err, errOut)
	}
	return out
}

func newVault(t *testing.T) (dir, vaultPath string) {
	t.Helper()
	dir = t.TempDir()
	pubs, _ := setup(t, dir)
	vaultPath = filepath.Join(dir, "personal.fsv")
	mustRun(t, initArgs(vaultPath, 3, pubs, names...)...)
	return dir, vaultPath
}

func TestAddListGetAcrossProcesses(t *testing.T) {
	t.Parallel()
	dir, v := newVault(t)

	mustCLI(t, "", "add", "-vault", v, "github_pat", "ghp_xxxxxxxxxxxx")
	mustCLI(t, "line one\nline two\n", "add", "-vault", v, "-kind", "note", "wifi")
	blob := append([]byte{0, 1, 2, 0xff, 0xfe}, bytes.Repeat([]byte("doc"), 3000)...)
	docPath := filepath.Join(dir, "contract.pdf")
	os.WriteFile(docPath, blob, 0o600)
	mustCLI(t, "", "add", "-vault", v, "-file", docPath, "-mime", "application/pdf", "contract.pdf")

	list := mustCLI(t, "", "list", "-vault", v)
	lines := strings.Split(strings.TrimSpace(list), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "contract.pdf") || !strings.HasPrefix(lines[1], "github_pat") ||
		!strings.HasPrefix(lines[2], "wifi") {
		t.Fatalf("list must be sorted by name:\n%s", list)
	}
	for i, kind := range []string{"document", "password", "note"} {
		if !strings.Contains(lines[i], kind) || !strings.Contains(lines[i], "2026-12-") {
			t.Errorf("line %d = %q", i, lines[i])
		}
	}

	if got := mustCLI(t, "", "get", "-vault", v, "github_pat"); got != "ghp_xxxxxxxxxxxx\n" {
		t.Errorf("password = %q", got)
	}
	if got := mustCLI(t, "", "get", "-vault", v, "wifi"); got != "line one\nline two\n" {
		t.Errorf("note = %q (one trailing newline is trimmed on input and added on output)", got)
	}
	if got := mustCLI(t, "", "get", "-vault", v, "contract.pdf"); got != string(blob) {
		t.Error("document to stdout differs")
	}
	outPath := filepath.Join(dir, "restored.pdf")
	mustCLI(t, "", "get", "-vault", v, "-o", outPath, "contract.pdf")
	if got, _ := os.ReadFile(outPath); !bytes.Equal(got, blob) {
		t.Error("document written with -o differs")
	}
	if _, _, err := runCLI(testPass, "", "get", "-vault", v, "-o", outPath, "contract.pdf"); err == nil {
		t.Error("get -o overwrote an existing file")
	}

	// Four changes: created plus three adds, all signed and verifiable.
	if out := mustCLI(t, "", "verify", v); !strings.Contains(out, "4 signed events") {
		t.Errorf("verify:\n%s", out)
	}
	data, _ := os.ReadFile(v)
	for _, secret := range []string{"github_pat", "ghp_xxxxxxxxxxxx", "contract.pdf", "line one"} {
		if bytes.Contains(data, []byte(secret)) {
			t.Errorf("vault file contains %q", secret)
		}
	}
}

func TestItemCommandsRefuseItemLayout(t *testing.T) {
	t.Parallel()
	dir, v := newVault(t)
	data, err := os.ReadFile(v)
	if err != nil {
		t.Fatal(err)
	}
	e, _, _ := testEnv(testPass)
	owner, err := loadOwner(e, filepath.Join(dir, "personal.owner.key"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := vault.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	u, err := vault.Open(parsed, owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := u.MigrateToV3(owner, 100); err != nil {
		t.Fatal(err)
	}
	if err := u.MigrateToItemLayout(owner, 101); err != nil {
		t.Fatal(err)
	}
	data, err = u.Vault.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v, data, 0600); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"list", "-vault", v},
		{"add", "-vault", v, "name", "value"},
		{"get", "-vault", v, "name"},
	} {
		_, _, err := runCLI(testPass, "", args...)
		if err == nil {
			t.Errorf("%v accepted an item-layout vault", args)
		}
		if !strings.Contains(err.Error(), "item-layout vault") {
			t.Errorf("%v: unclear refusal: %q", args, err)
		}
	}
}

func TestAddDuplicateReplaceAndErrors(t *testing.T) {
	t.Parallel()
	_, v := newVault(t)
	mustCLI(t, "", "add", "-vault", v, "token", "one")

	before, _ := os.ReadFile(v)
	if _, _, err := runCLI(testPass, "", "add", "-vault", v, "token", "two"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate: %v", err)
	}
	if _, _, err := runCLI(testPass, "", "add", "-vault", v, "bin", "\xff\xfe"); err == nil {
		t.Fatal("binary password accepted")
	}
	if _, _, err := runCLI("not the passphrase", "", "add", "-vault", v, "x", "y"); err == nil || !strings.Contains(err.Error(), "wrong passphrase") {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if _, _, err := runCLI("not the passphrase", "", "list", "-vault", v); err == nil {
		t.Fatal("list with wrong passphrase succeeded")
	}
	if after, _ := os.ReadFile(v); !bytes.Equal(before, after) {
		t.Fatal("a refused add changed the vault")
	}

	mustCLI(t, "", "add", "-vault", v, "-replace", "token", "two")
	if got := mustCLI(t, "", "get", "-vault", v, "token"); got != "two\n" {
		t.Fatalf("after replace = %q", got)
	}
	if out := mustCLI(t, "", "list", "-vault", v); strings.Count(out, "\n") != 1 {
		t.Fatalf("replace must not duplicate:\n%s", out)
	}

	if _, _, err := runCLI(testPass, "", "get", "-vault", v, "missing"); err == nil || !strings.Contains(err.Error(), "no item") {
		t.Fatalf("missing item: %v", err)
	}
	for name, args := range map[string][]string{
		"no vault":        {"add", "name", "value"},
		"no name":         {"add", "-vault", v},
		"value and file":  {"add", "-vault", v, "-file", "f", "name", "value"},
		"three arguments": {"add", "-vault", v, "a", "b", "c"},
		"get no name":     {"get", "-vault", v},
		"list no vault":   {"list"},
	} {
		if _, _, err := runCLI(testPass, "", args...); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestListEmptyVault(t *testing.T) {
	t.Parallel()
	_, v := newVault(t)
	if out := mustCLI(t, "", "list", "-vault", v); strings.TrimSpace(out) != "No items." {
		t.Fatalf("list = %q", out)
	}
}

func TestConcurrentAddsLoseNothing(t *testing.T) {
	t.Parallel()
	_, v := newVault(t)
	const writers = 5
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errOut, err := runCLI(testPass, "", "add", "-vault", v, fmt.Sprintf("item-%d", i), fmt.Sprintf("value-%d", i))
			if err != nil {
				err = fmt.Errorf("writer %d: %w\n%s", i, err, errOut)
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	list := mustCLI(t, "", "list", "-vault", v)
	for i := 0; i < writers; i++ {
		if !strings.Contains(list, fmt.Sprintf("item-%d ", i)) {
			t.Errorf("lost update: item-%d missing\n%s", i, list)
		}
	}
	data, _ := os.ReadFile(v)
	parsed, err := vault.Parse(data)
	if err != nil {
		t.Fatalf("vault corrupted by concurrent writers: %v", err)
	}
	if rep, err := parsed.Verify(nil); err != nil || rep.Length != 1+writers {
		t.Fatalf("audit chain after concurrent writers: %v %+v", err, rep)
	}
}

func TestEnvironmentDefaults(t *testing.T) {
	_, v := newVault(t) // not parallel: uses t.Setenv
	t.Setenv("FOREVERSAFE_VAULT", v)
	mustCLI(t, "", "add", "github_pat", "ghp_abc")
	if got := mustCLI(t, "", "get", "github_pat"); got != "ghp_abc\n" {
		t.Fatalf("got %q", got)
	}
	t.Setenv("FOREVERSAFE_OWNER_KEY", filepath.Join(filepath.Dir(v), "nope.key"))
	if _, _, err := runCLI(testPass, "", "list"); err == nil {
		t.Fatal("explicit missing key file ignored")
	}
}

// runConfirm runs a command with a scripted answer to the confirmation question and records whether it was asked.
func runConfirm(answer bool, asked *bool, args ...string) (string, string, error) {
	e, out, errOut := testEnv(testPass)
	e.Confirm = func(string) (bool, error) { *asked = true; return answer, nil }
	err := run(e, args)
	return out.String(), errOut.String(), err
}

func vaultItems(t *testing.T, v string) []string {
	t.Helper()
	var names []string
	for _, l := range strings.Split(strings.TrimSpace(mustCLI(t, "", "list", "-vault", v)), "\n") {
		if f := strings.Fields(l); len(f) > 0 && l != "No items." {
			names = append(names, f[0])
		}
	}
	return names
}

func TestRemoveItem(t *testing.T) {
	t.Parallel()
	_, v := newVault(t)
	mustCLI(t, "", "add", "-vault", v, "keep", "kept-value-1")
	mustCLI(t, "", "add", "-vault", v, "drop", "dropped-value-2")
	before := vaultEvents(t, v)

	// Declining changes nothing; so does a missing item, without even asking.
	var asked bool
	if _, _, err := runConfirm(false, &asked, "remove", "-vault", v, "drop"); err == nil || !asked {
		t.Fatalf("declined: err %v, asked %v", err, asked)
	}
	asked = false
	if _, _, err := runConfirm(true, &asked, "remove", "-vault", v, "nope"); err == nil || !strings.Contains(err.Error(), "no item") || asked {
		t.Fatalf("missing: err %v, asked %v", err, asked)
	}
	if vaultEvents(t, v) != before || len(vaultItems(t, v)) != 2 {
		t.Fatal("a refused removal changed the vault")
	}

	asked = false
	out, errOut, err := runConfirm(true, &asked, "remove", "-vault", v, "drop")
	if err != nil || !asked {
		t.Fatalf("remove: %v asked %v\n%s", err, asked, errOut)
	}
	if !strings.Contains(out, "Removed") || !strings.Contains(out, "Older copies of the vault file") {
		t.Errorf("the output must warn that backups still hold the item:\n%s", out)
	}
	if got := vaultItems(t, v); len(got) != 1 || got[0] != "keep" {
		t.Fatalf("items = %v", got)
	}
	if vaultEvents(t, v) != before+1 {
		t.Errorf("removal must be one signed event")
	}
	if _, _, err := runCLI(testPass, "", "get", "-vault", v, "drop"); err == nil {
		t.Error("the removed item can still be read")
	}
	if got := mustCLI(t, "", "get", "-vault", v, "keep"); got != "kept-value-1\n" {
		t.Errorf("the other item = %q", got)
	}

	// -y skips the question.
	mustCLI(t, "", "add", "-vault", v, "again", "x")
	asked = false
	if _, _, err := runConfirm(false, &asked, "remove", "-vault", v, "-y", "again"); err != nil || asked {
		t.Fatalf("-y: %v asked %v", err, asked)
	}
	if _, _, err := runCLI("wrong passphrase!!", "", "remove", "-vault", v, "-y", "keep"); err == nil {
		t.Error("a wrong passphrase must not remove anything")
	}
	if got := vaultItems(t, v); len(got) != 1 {
		t.Errorf("items = %v", got)
	}
}

func TestRenameItem(t *testing.T) {
	t.Parallel()
	_, v := newVault(t)
	mustCLI(t, "", "add", "-vault", v, "old-name", "secret-value-3")
	mustCLI(t, "", "add", "-vault", v, "taken", "x")
	before := vaultEvents(t, v)

	for name, args := range map[string][]string{
		"missing":   {"rename", "-vault", v, "nope", "new"},
		"taken":     {"rename", "-vault", v, "old-name", "taken"},
		"same name": {"rename", "-vault", v, "taken", "taken"},
		"one name":  {"rename", "-vault", v, "taken"},
	} {
		if _, _, err := runCLI(testPass, "", args...); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if vaultEvents(t, v) != before {
		t.Fatal("a refused rename changed the vault")
	}

	out := mustCLI(t, "", "rename", "-vault", v, "old-name", "new-name")
	if !strings.Contains(out, `Renamed "old-name" to "new-name"`) || vaultEvents(t, v) != before+1 {
		t.Errorf("rename: %q, events %d want %d", out, vaultEvents(t, v), before+1)
	}
	if got := mustCLI(t, "", "get", "-vault", v, "new-name"); got != "secret-value-3\n" {
		t.Errorf("value after rename = %q", got)
	}
	if _, _, err := runCLI(testPass, "", "get", "-vault", v, "old-name"); err == nil {
		t.Error("the old name still works")
	}
}

func vaultEvents(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return len(v.Audit)
}
