package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// field returns the text after "label:" on the first matching line.
func field(out, label string) string {
	for _, l := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(l, label); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

func TestRecoveryEndToEnd(t *testing.T) {
	t.Parallel()
	dir, v := newVault(t)
	mustCLI(t, "", "add", "-vault", v, "github_pat", "ghp_xxxxxxxxxxxx")
	original, _ := os.ReadFile(v)

	// The owner key file is lost: recovery must not need it.
	if err := os.Remove(filepath.Join(dir, "personal.owner.key")); err != nil {
		t.Fatal(err)
	}

	base := filepath.Join(dir, "rec")
	reqOut := mustCLI(t, "", "recover-request", "-vault", v, "-o", base)
	fp := field(reqOut, "Request fingerprint:")
	if fp == "" || !strings.Contains(reqOut, "3 of 5") {
		t.Fatalf("recover-request output:\n%s", reqOut)
	}

	// Contacts 1, 3 and 5 each see the same fingerprint and release.
	var returns []string
	for _, n := range []int{1, 3, 5} {
		ret := filepath.Join(dir, fmt.Sprintf("return%d.json", n))
		out := mustCLI(t, "", "release-share", "-vault", v, "-key", filepath.Join(dir, fmt.Sprintf("c%d.key", n)),
			"-request", base+".request", "-o", ret)
		if got := field(out, "Request fingerprint:"); got != fp {
			t.Errorf("contact %d sees fingerprint %q, requester gave %q", n, got, fp)
		}
		if !strings.Contains(out, fmt.Sprintf("%d of 5", n)) || !strings.Contains(out, "share set 1") {
			t.Errorf("contact %d output:\n%s", n, out)
		}
		returns = append(returns, ret)
	}

	recovered := filepath.Join(dir, "recovered.fsv")
	out := mustCLI(t, "", "recover", "-vault", v, "-key", base+".key", "-request", base+".request",
		"-share", returns[0], "-share", returns[1], "-share", returns[2], "-o", recovered)
	if !strings.Contains(out, "1 items") || !strings.Contains(out, "3 of 3 usable") {
		t.Fatalf("recover output:\n%s", out)
	}
	if after, _ := os.ReadFile(v); !bytes.Equal(after, original) {
		t.Fatal("the original vault was modified")
	}

	// The new owner key file opens the recovered vault.
	if got := mustCLI(t, "", "get", "-vault", recovered, "github_pat"); got != "ghp_xxxxxxxxxxxx\n" {
		t.Fatalf("recovered item = %q", got)
	}
	vo := mustCLI(t, "", "verify", recovered)
	if !strings.Contains(vo, "3 signed events") || !strings.Contains(vo, "owner replaced") {
		t.Errorf("verify of recovered vault:\n%s", vo)
	}
	// It is a normal vault again: new items can be added.
	mustCLI(t, "", "add", "-vault", recovered, "after", "recovery")

	// A fresh recovery of the recovered vault still works with the same contacts.
	base2 := filepath.Join(dir, "rec2")
	mustCLI(t, "", "recover-request", "-vault", recovered, "-o", base2)
	var returns2 []string
	for _, n := range []int{2, 4, 5} {
		ret := filepath.Join(dir, fmt.Sprintf("second%d.json", n))
		mustCLI(t, "", "release-share", "-vault", recovered, "-key", filepath.Join(dir, fmt.Sprintf("c%d.key", n)),
			"-request", base2+".request", "-o", ret, "-y")
		returns2 = append(returns2, ret)
	}
	again := filepath.Join(dir, "again.fsv")
	mustCLI(t, "", "recover", "-vault", recovered, "-key", base2+".key", "-request", base2+".request",
		"-share", returns2[0], "-share", returns2[1], "-share", returns2[2], "-o", again)
	if got := mustCLI(t, "", "get", "-vault", again, "after"); got != "recovery\n" {
		t.Fatalf("second recovery = %q", got)
	}
}

func TestOldOwnerKeyDoesNotOpenRecoveredVault(t *testing.T) {
	t.Parallel()
	dir, v := newVault(t)
	base := filepath.Join(dir, "rec")
	mustCLI(t, "", "recover-request", "-vault", v, "-o", base)
	var share []string
	for _, n := range []int{1, 2, 3} {
		ret := filepath.Join(dir, fmt.Sprintf("r%d.json", n))
		mustCLI(t, "", "release-share", "-vault", v, "-key", filepath.Join(dir, fmt.Sprintf("c%d.key", n)),
			"-request", base+".request", "-o", ret)
		share = append(share, "-share", ret)
	}
	recovered := filepath.Join(dir, "r.fsv")
	mustCLI(t, "", append([]string{"recover", "-vault", v, "-key", base + ".key", "-request", base + ".request", "-o", recovered}, share...)...)
	if _, _, err := runCLI(testPass, "", "list", "-vault", recovered, "-key", filepath.Join(dir, "personal.owner.key")); err == nil {
		t.Fatal("the replaced owner key still opens the vault")
	}
}

func TestReleaseShareSafeguards(t *testing.T) {
	t.Parallel()
	dir, v := newVault(t)
	base := filepath.Join(dir, "rec")
	mustCLI(t, "", "recover-request", "-vault", v, "-o", base)
	c1 := filepath.Join(dir, "c1.key")
	req := base + ".request"

	// Declining writes nothing.
	e, _, _ := testEnv(testPass)
	e.Confirm = func(string) (bool, error) { return false, nil }
	declined := filepath.Join(dir, "declined.json")
	if err := run(e, []string{"release-share", "-vault", v, "-key", c1, "-request", req, "-o", declined}); err == nil {
		t.Fatal("declined release succeeded")
	}
	if _, err := os.Stat(declined); err == nil {
		t.Fatal("a declined release wrote a file")
	}

	// A request for another vault is refused.
	_, other := newVault(t)
	otherBase := filepath.Join(dir, "other")
	mustCLI(t, "", "recover-request", "-vault", other, "-o", otherBase)
	cases := map[string][]string{
		"request for another vault":  {"release-share", "-vault", v, "-key", c1, "-request", otherBase + ".request", "-o", filepath.Join(dir, "x1.json")},
		"owner key as contact key":   {"release-share", "-vault", v, "-key", filepath.Join(dir, "personal.owner.key"), "-request", req, "-o", filepath.Join(dir, "x2.json")},
		"not a contact of the vault": {"release-share", "-vault", v, "-key", base + ".key", "-request", req, "-o", filepath.Join(dir, "x3.json")},
		"missing flag":               {"release-share", "-vault", v, "-key", c1, "-request", req},
		"garbage request":            {"release-share", "-vault", v, "-key", c1, "-request", c1, "-o", filepath.Join(dir, "x4.json")},
	}
	for name, args := range cases {
		if _, _, err := runCLI(testPass, "", args...); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, _, err := runCLI("wrong passphrase", "", "release-share", "-vault", v, "-key", c1, "-request", req, "-o", filepath.Join(dir, "x5.json")); err == nil {
		t.Error("wrong passphrase accepted")
	}
	for _, n := range []string{"x1", "x2", "x3", "x4", "x5"} {
		if _, err := os.Stat(filepath.Join(dir, n+".json")); err == nil {
			t.Errorf("%s.json was written by a refused release", n)
		}
	}

	// An existing output file is never overwritten.
	ret := filepath.Join(dir, "ok.json")
	mustCLI(t, "", "release-share", "-vault", v, "-key", c1, "-request", req, "-o", ret)
	if _, _, err := runCLI(testPass, "", "release-share", "-vault", v, "-key", c1, "-request", req, "-o", ret); err == nil {
		t.Error("overwrote an existing return file")
	}
}

func TestRecoverFailsSafely(t *testing.T) {
	t.Parallel()
	dir, v := newVault(t)
	base := filepath.Join(dir, "rec")
	mustCLI(t, "", "recover-request", "-vault", v, "-o", base)
	var rets []string
	for _, n := range []int{1, 2, 3} {
		ret := filepath.Join(dir, fmt.Sprintf("r%d.json", n))
		mustCLI(t, "", "release-share", "-vault", v, "-key", filepath.Join(dir, fmt.Sprintf("c%d.key", n)),
			"-request", base+".request", "-o", ret, "-y")
		rets = append(rets, ret)
	}
	common := []string{"recover", "-vault", v, "-key", base + ".key", "-request", base + ".request"}

	// Two of the three needed shares.
	out := filepath.Join(dir, "short.fsv")
	_, errOut, err := runCLI(testPass, "", append(common, "-share", rets[0], "-share", rets[1], "-o", out)...)
	if err == nil || !strings.Contains(errOut, "2 usable, 3 needed") {
		t.Fatalf("two shares: %v\n%s", err, errOut)
	}
	for _, p := range []string{out, filepath.Join(dir, "short.owner.key")} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s written by a failed recovery", p)
		}
	}

	// A return from another recovery request is unusable.
	otherBase := filepath.Join(dir, "rec-other")
	mustCLI(t, "", "recover-request", "-vault", v, "-o", otherBase)
	stray := filepath.Join(dir, "stray.json")
	mustCLI(t, "", "release-share", "-vault", v, "-key", filepath.Join(dir, "c4.key"), "-request", otherBase+".request", "-o", stray, "-y")
	if _, _, err := runCLI(testPass, "", append(common, "-share", rets[0], "-share", rets[1], "-share", stray, "-o", out)...); err == nil {
		t.Fatal("a share from another request was accepted")
	}

	// Wrong recovery key passphrase, junk share file, existing output.
	if _, _, err := runCLI("wrong passphrase", "", append(common, "-share", rets[0], "-share", rets[1], "-share", rets[2], "-o", out)...); err == nil {
		t.Error("wrong passphrase accepted")
	}
	if _, _, err := runCLI(testPass, "", append(common, "-share", base+".request", "-o", out)...); err == nil {
		t.Error("request file accepted as a share")
	}
	if _, _, err := runCLI(testPass, "", append(common, "-share", rets[0], "-share", rets[1], "-share", rets[2], "-o", v)...); err == nil {
		t.Error("recover overwrote the original vault")
	}

	good := filepath.Join(dir, "good.fsv")
	mustCLI(t, "", append(common, "-share", rets[0], "-share", rets[1], "-share", rets[2], "-o", good)...)
	if _, err := os.Stat(good); err != nil {
		t.Fatal(err)
	}
}

func TestRecoverRequestRefusesBadInput(t *testing.T) {
	t.Parallel()
	dir, v := newVault(t)
	base := filepath.Join(dir, "rec")
	mustCLI(t, "", "recover-request", "-vault", v, "-o", base)
	if _, _, err := runCLI(testPass, "", "recover-request", "-vault", v, "-o", base); err == nil {
		t.Error("overwrote an earlier request")
	}
	if _, _, err := runCLI(testPass, "", "recover-request", "-vault", filepath.Join(dir, "missing.fsv"), "-o", filepath.Join(dir, "m")); err == nil {
		t.Error("missing vault accepted")
	}
	// A tampered vault is refused before any key is made.
	data, _ := os.ReadFile(v)
	i := bytes.Index(data, []byte(`"ciphertext": "`)) + len(`"ciphertext": "`) + 3
	data[i] ^= 0x01
	bad := filepath.Join(dir, "bad.fsv")
	os.WriteFile(bad, data, 0o600)
	if _, _, err := runCLI(testPass, "", "recover-request", "-vault", bad, "-o", filepath.Join(dir, "b")); err == nil {
		t.Error("tampered vault accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "b.key")); err == nil {
		t.Error("a key was created for a tampered vault")
	}
}
