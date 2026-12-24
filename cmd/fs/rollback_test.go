package main

import (
	"crypto/hpke"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/heads"
	"github.com/appexuk/foreversafe/internal/vault"
)

// machine runs commands as one computer with its own remembered history.
type machine struct {
	t     *testing.T
	state string
}

func newMachine(t *testing.T) *machine {
	return &machine{t: t, state: filepath.Join(t.TempDir(), "config", "heads.json")}
}

func (m *machine) run(args ...string) (stdout, stderr string, err error) {
	e, out, errOut := testEnv(testPass)
	e.Heads = &heads.Store{Path: m.state}
	err = run(e, args)
	return out.String(), errOut.String(), err
}

func (m *machine) must(args ...string) string {
	m.t.Helper()
	out, errOut, err := m.run(args...)
	if err != nil {
		m.t.Fatalf("%v: %v\n%s", args, err, errOut)
	}
	return out
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRolledBackCopyIsRefusedByEveryCommand(t *testing.T) {
	t.Parallel()
	dir, v := newVault(t)
	m := newMachine(t)
	m.must("add", "-vault", v, "first", "1")
	old := filepath.Join(dir, "old.fsv")
	copyFile(t, v, old) // a backup after one item
	m.must("add", "-vault", v, "second", "2")
	m.must("remove", "-vault", v, "-y", "first")

	// The vault file is replaced by the older copy: nothing inside it is wrong, it is simply old.
	copyFile(t, old, v)
	stale, _ := os.ReadFile(v)
	for _, args := range [][]string{
		{"list", "-vault", v}, {"get", "-vault", v, "first"}, {"contacts", "-vault", v}, {"add", "-vault", v, "x", "y"},
		{"remove", "-vault", v, "-y", "first"}, {"rename", "-vault", v, "first", "other"}, {"verify", v},
		{"export", "-vault", v, "-o", filepath.Join(dir, "export.fsv")},
		{"add-contact", "-vault", v, "-contact", "Zed=" + filepath.Join(dir, "c1.pub")},
	} {
		_, _, err := m.run(args...)
		if err == nil || !strings.Contains(err.Error(), "older than one already seen") || !strings.Contains(err.Error(), "-accept-rollback") {
			t.Errorf("%v: err = %v", args, err)
		}
	}
	if now, _ := os.ReadFile(v); string(now) != string(stale) {
		t.Fatal("a refused command changed the vault file")
	}
	if _, err := os.Stat(filepath.Join(dir, "export.fsv")); err == nil {
		t.Fatal("a stale copy was exported")
	}

	// verify still says what it checked, then fails.
	out, _, err := m.run("verify", v)
	if err == nil || !strings.Contains(out, "OK") {
		t.Errorf("verify output %q, err %v", out, err)
	}

	// A machine that never saw the newer history has nothing to compare with.
	if _, _, err := newMachine(t).run("list", "-vault", v); err != nil {
		t.Errorf("another machine: %v", err)
	}

	// Accepting on purpose works once, warns, and makes the older copy the reference.
	out, errOut, err := m.run("list", "-vault", v, "-accept-rollback")
	if err != nil || !strings.Contains(out, "first") || !strings.Contains(errOut, "warning: trusting") {
		t.Fatalf("accept: %v\n%s\n%s", err, out, errOut)
	}
	if _, errOut, err := m.run("list", "-vault", v); err != nil || errOut != "" {
		t.Errorf("after accepting: %v %q", err, errOut)
	}
}

func TestForkedCopyIsRefused(t *testing.T) {
	t.Parallel()
	dir, v := newVault(t)
	m := newMachine(t)
	m.must("add", "-vault", v, "a", "1")
	fork := filepath.Join(dir, "fork.fsv")
	copyFile(t, v, fork)
	// Elsewhere (a machine with no memory) the copy moves on in a different direction, further than here.
	other := newMachine(t)
	for _, n := range []string{"x", "y"} {
		if _, errOut, err := other.run("add", "-vault", fork, "-key", filepath.Join(dir, "personal.owner.key"), n, "z"); err != nil {
			t.Fatal(err, errOut)
		}
	}
	m.must("add", "-vault", v, "b", "2")

	_, _, err := m.run("list", "-vault", fork, "-key", filepath.Join(dir, "personal.owner.key"))
	if err == nil || !strings.Contains(err.Error(), "different history") {
		t.Fatalf("fork: %v", err)
	}
	if _, errOut, err := m.run("list", "-vault", fork, "-key", filepath.Join(dir, "personal.owner.key"), "-accept-rollback"); err != nil || !strings.Contains(errOut, "fork") {
		t.Errorf("accept fork: %v %q", err, errOut)
	}
}

func TestRotateRevokesContactsAndKeepsData(t *testing.T) {
	t.Parallel()
	dir, v := newVault(t)
	m := newMachine(t)
	m.must("add", "-vault", v, "keep", "secret-before-rotation")
	old := filepath.Join(dir, "before-rotation.fsv")
	copyFile(t, v, old)

	// Declining a confirmation changes no bytes.
	var declineAsked bool
	e, out, errOut := testEnv(testPass)
	e.Heads = &heads.Store{Path: m.state}
	e.Confirm = func(string) (bool, error) { declineAsked = true; return false, nil }
	before, _ := os.ReadFile(v)
	if err := run(e, []string{"rotate", "-vault", v, "-remove", "Eve"}); err == nil || !declineAsked {
		t.Fatalf("decline: err %v asked %v stdout %s stderr %s", err, declineAsked, out, errOut)
	}
	after, _ := os.ReadFile(v)
	if string(before) != string(after) {
		t.Fatal("declining rotation changed the vault")
	}

	// Rotation reissues 3-of-4, removes Eve, and keeps the item.
	m.must("rotate", "-vault", v, "-remove", "Eve", "-t", "3", "-y")
	data, err := os.ReadFile(v)
	if err != nil {
		t.Fatal(err)
	}
	nv, err := vault.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if nv.Recovery.Threshold != 3 || nv.Recovery.Total != 4 || nv.Recovery.ShareSet != 2 {
		t.Fatalf("rotated policy = %+v", nv.Recovery)
	}
	u, err := vault.Open(nv, mustOwner(t, filepath.Join(dir, "personal.owner.key")))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if _, ok := u.Contents.Find("keep"); !ok {
		t.Fatal("rotation lost the item")
	}
	for _, c := range u.Contents.Contacts {
		if c.Label == "Eve" {
			t.Fatal("Eve remains in the rotated vault")
		}
	}

	// The old file and old owner key still open separately.
	oldData, _ := os.ReadFile(old)
	oldOwner, err := crypto.ParseKeyFile(mustRead(t, filepath.Join(dir, "personal.owner.key")))
	if err != nil {
		t.Fatal(err)
	}
	seed, err := oldOwner.Unprotect([]byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := crypto.OwnerKeysFromSeed(seed)
	clear(seed)
	if err != nil {
		t.Fatal(err)
	}
	oldVault, err := vault.Parse(oldData)
	if err != nil {
		t.Fatal(err)
	}
	oldUnlocked, err := vault.Open(oldVault, owner)
	if err != nil {
		t.Fatalf("the old file should remain readable: %v", err)
	}
	defer oldUnlocked.Close()
	if _, ok := oldUnlocked.Contents.Find("keep"); !ok {
		t.Fatal("the old file lost the item")
	}

	// Eve's key is not a contact in the rotated file.
	if _, err := vault.OpenContactShare(nv, mustKEM(t, filepath.Join(dir, "c5.key"))); err == nil {
		t.Fatal("revoked Eve has a share in the rotated vault")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustOwner(t *testing.T, p string) *crypto.OwnerKeys {
	t.Helper()
	kf, err := crypto.ParseKeyFile(mustRead(t, p))
	if err != nil {
		t.Fatal(err)
	}
	seed, err := kf.Unprotect([]byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(seed)
	owner, err := crypto.OwnerKeysFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return owner
}

func mustKEM(t *testing.T, p string) hpke.PrivateKey {
	t.Helper()
	kf, err := crypto.ParseKeyFile(mustRead(t, p))
	if err != nil {
		t.Fatal(err)
	}
	seed, err := kf.Unprotect([]byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(seed)
	k, err := crypto.KEMKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestHistoryIsRememberedAcrossOrdinaryUse(t *testing.T) {
	t.Parallel()
	_, v := newVault(t)
	m := newMachine(t)
	m.must("add", "-vault", v, "a", "1")
	m.must("rename", "-vault", v, "a", "b")
	m.must("list", "-vault", v)
	m.must("get", "-vault", v, "b")
	m.must("remove", "-vault", v, "-y", "b")
	m.must("verify", v)

	data, err := os.ReadFile(m.state)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"seq": 3`) { // created, add, rename, remove
		t.Errorf("state = %s", data)
	}
	if info, _ := os.Stat(m.state); info.Mode().Perm() != 0o600 {
		t.Errorf("state file mode %v", info.Mode())
	}
	if info, _ := os.Stat(filepath.Dir(m.state)); info.Mode().Perm() != 0o700 {
		t.Errorf("state dir mode %v", info.Mode())
	}
}

func TestDamagedStateFileStopsTheCommand(t *testing.T) {
	t.Parallel()
	_, v := newVault(t)
	m := newMachine(t)
	os.MkdirAll(filepath.Dir(m.state), 0o700)
	os.WriteFile(m.state, []byte("garbage"), 0o600)
	_, _, err := m.run("list", "-vault", v)
	if err == nil || !strings.Contains(err.Error(), "rollback protection") || !strings.Contains(err.Error(), "damaged") {
		t.Errorf("err = %v", err)
	}
}
