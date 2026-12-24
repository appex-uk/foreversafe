package main

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/storage"
	"github.com/appexuk/foreversafe/internal/vault"
)

const testPass = "correct horse battery"

func TestCLIHandlersUseApplicationBoundary(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("cli.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "cli.go", data, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"runInit", "runAdd", "runList", "runGet", "runContacts",
		"runAddContact", "runRecoverRequest", "runReleaseShare", "runRecover",
	} {
		var found *ast.FuncDecl
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == name {
				found = fn
				break
			}
		}
		if found == nil {
			t.Fatalf("missing CLI handler %s", name)
		}
		start := fset.Position(found.Pos()).Offset
		end := fset.Position(found.End()).Offset
		body := string(data[start:end])
		if !strings.Contains(body, "app.") {
			t.Errorf("%s does not call internal/app", name)
		}
		if strings.Contains(body, "vault.") {
			t.Errorf("%s still calls the vault package directly", name)
		}
	}
}

func testEnv(pass string) (env, *bytes.Buffer, *bytes.Buffer) {
	var out, errOut bytes.Buffer
	return env{
		Stdout: &out, Stderr: &errOut,
		Now:        func() time.Time { return time.Unix(1796999999, 0) },
		Passphrase: func(string) ([]byte, error) { return []byte(pass), nil },
		Value:      func(string) ([]byte, error) { return nil, errors.New("no value supplied") },
		Confirm:    func(string) (bool, error) { return true, nil },
	}, &out, &errOut
}

func mustRun(t *testing.T, args ...string) string {
	t.Helper()
	e, out, errOut := testEnv(testPass)
	if err := run(e, args); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, errOut)
	}
	return out.String()
}

// setup generates five contacts and returns their public key paths and the
// fingerprints keygen reported.
func setup(t *testing.T, dir string) (pubs []string, fps []string) {
	t.Helper()
	for i := 1; i <= 5; i++ {
		key := filepath.Join(dir, fmt.Sprintf("c%d.key", i))
		out := mustRun(t, "keygen", "-o", key)
		pubs = append(pubs, filepath.Join(dir, fmt.Sprintf("c%d.pub", i)))
		for _, line := range strings.Split(out, "\n") {
			if fp, ok := strings.CutPrefix(line, "Fingerprint: "); ok {
				fps = append(fps, fp)
			}
		}
	}
	if len(fps) != 5 {
		t.Fatalf("fingerprints: %v", fps)
	}
	return pubs, fps
}

func initArgs(vaultPath string, k int, pubs []string, names ...string) []string {
	args := []string{"init", "-o", vaultPath, "-t", fmt.Sprint(k)}
	for i, p := range pubs {
		args = append(args, "-contact", names[i]+"="+p)
	}
	return args
}

var names = []string{"Alice", "Bob", "Charlie", "Dave", "Eve"}

func TestKeygenInitVerify(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pubs, fps := setup(t, dir)
	vaultPath := filepath.Join(dir, "personal.fsv")

	out := mustRun(t, initArgs(vaultPath, 3, pubs, names...)...)
	for i, name := range names {
		if !strings.Contains(out, name) || !strings.Contains(out, fps[i]) {
			t.Errorf("init output lacks %s or its fingerprint %s:\n%s", name, fps[i], out)
		}
	}
	if !strings.Contains(out, "3 of 5") {
		t.Errorf("init output lacks the policy:\n%s", out)
	}

	ownerPath := filepath.Join(dir, "personal.owner.key")
	for _, p := range []string{vaultPath, ownerPath, filepath.Join(dir, "c1.key"), pubs[0]} {
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", p, info, err)
		}
	}

	// The vault parses, verifies, and the owner key file opens it.
	data, _ := os.ReadFile(vaultPath)
	v, err := vault.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if v.Created != 1796999999 || len(v.Audit) != 1 || v.Audit[0].Type != vault.EventVaultCreated {
		t.Fatalf("vault = created %d, audit %+v", v.Created, v.Audit)
	}
	kfData, _ := os.ReadFile(ownerPath)
	kf, err := crypto.ParseKeyFile(kfData)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := kf.Unprotect([]byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := crypto.OwnerKeysFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	u, err := vault.Open(v, owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Contents.Contacts) != 5 || u.Contents.Contacts[1].Label != "Bob" {
		t.Fatalf("contacts = %+v", u.Contents.Contacts)
	}
	if bytes.Contains(data, []byte(testPass)) {
		t.Fatal("passphrase leaked into the vault file")
	}

	v1 := mustRun(t, "verify", vaultPath)
	if !strings.Contains(v1, "OK") || !strings.Contains(v1, "3 of 5") || !strings.Contains(v1, "1 signed events") {
		t.Errorf("verify output:\n%s", v1)
	}
}

func TestVerifyFailsOnTamperedFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pubs, _ := setup(t, dir)
	vaultPath := filepath.Join(dir, "v.fsv")
	mustRun(t, initArgs(vaultPath, 2, pubs, names...)...)

	data, _ := os.ReadFile(vaultPath)
	i := bytes.Index(data, []byte(`"ciphertext": "`)) + len(`"ciphertext": "`) + 3
	if data[i] == 'A' {
		data[i] = 'B'
	} else {
		data[i] = 'A'
	}
	bad := filepath.Join(dir, "bad.fsv")
	os.WriteFile(bad, data, 0o600)

	e, _, _ := testEnv(testPass)
	err := run(e, []string{"verify", bad})
	if err == nil || !strings.Contains(err.Error(), "FAILED verification") {
		t.Fatalf("got %v", err)
	}
}

func TestInitNeverOverwritesAndCleansUp(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pubs, _ := setup(t, dir)
	vaultPath := filepath.Join(dir, "v.fsv")
	mustRun(t, initArgs(vaultPath, 3, pubs, names...)...)
	before, _ := os.ReadFile(vaultPath)

	e, _, _ := testEnv(testPass)
	if err := run(e, initArgs(vaultPath, 3, pubs, names...)); !errors.Is(err, storage.ErrExists) {
		t.Fatalf("second init: %v", err)
	}
	if after, _ := os.ReadFile(vaultPath); !bytes.Equal(before, after) {
		t.Fatal("existing vault was modified")
	}

	// A failed init creates neither file.
	other := filepath.Join(dir, "other.fsv")
	if err := run(e, initArgs(other, 6, pubs, names...)); err == nil {
		t.Fatal("threshold above contact count accepted")
	}
	for _, p := range []string{other, filepath.Join(dir, "other.owner.key")} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s was left behind", p)
		}
	}
	// A key file left over from an earlier init must not be clobbered either.
	third := filepath.Join(dir, "third.fsv")
	args := append(initArgs(third, 3, pubs, names...), "-owner-key", filepath.Join(dir, "v.owner.key"))
	if err := run(e, args); !errors.Is(err, storage.ErrExists) {
		t.Fatalf("reused an existing owner key path: %v", err)
	}
	if _, err := os.Stat(third); err == nil {
		t.Fatal("vault written although its owner key path was taken")
	}
}

func TestInitRejectsBadInput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pubs, _ := setup(t, dir)
	notKey := filepath.Join(dir, "junk.pub")
	os.WriteFile(notKey, []byte("AQID\n"), 0o600)

	cases := map[string][]string{
		"duplicate public key": initArgs(filepath.Join(dir, "a.fsv"), 2, []string{pubs[0], pubs[0], pubs[1]}, "A", "B", "C"),
		"junk public key":      initArgs(filepath.Join(dir, "b.fsv"), 2, []string{pubs[0], notKey}, "A", "B"),
		"missing public key":   initArgs(filepath.Join(dir, "c.fsv"), 2, []string{pubs[0], filepath.Join(dir, "nope.pub")}, "A", "B"),
		"bad contact flag":     {"init", "-o", filepath.Join(dir, "d.fsv"), "-t", "2", "-contact", "novalue", "-contact", "x=" + pubs[0]},
		"missing -t":           {"init", "-o", filepath.Join(dir, "e.fsv"), "-contact", "A=" + pubs[0]},
		"missing -o":           {"init", "-t", "2"},
		"no command":           nil,
		"unknown command":      {"frobnicate"},
	}
	for name, args := range cases {
		e, _, _ := testEnv(testPass)
		if err := run(e, args); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, en := range entries {
		if strings.HasSuffix(en.Name(), ".fsv") || strings.HasSuffix(en.Name(), ".owner.key") {
			t.Errorf("failed init left %s", en.Name())
		}
	}
}

func TestPassphraseRules(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	e, _, _ := testEnv("short")
	if err := run(e, []string{"keygen", "-o", filepath.Join(dir, "k.key")}); err == nil || !strings.Contains(err.Error(), "at least") {
		t.Fatalf("short passphrase: %v", err)
	}
	n := 0
	e.Passphrase = func(string) ([]byte, error) { n++; return []byte(fmt.Sprintf("passphrase number %d", n)), nil }
	if err := run(e, []string{"keygen", "-o", filepath.Join(dir, "k.key")}); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("mismatched passphrases: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("failed keygen left files: %v", entries)
	}

	good, _, _ := testEnv(testPass)
	if err := run(good, []string{"keygen", "-o", filepath.Join(dir, "k.key")}); err != nil {
		t.Fatal(err)
	}
	if err := run(good, []string{"keygen", "-o", filepath.Join(dir, "k.key")}); !errors.Is(err, storage.ErrExists) {
		t.Fatalf("overwrite: %v", err)
	}
}
