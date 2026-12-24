package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAddContactEndToEnd(t *testing.T) {
	t.Parallel()
	dir, v := newVault(t)
	mustCLI(t, "", "add", "-vault", v, "github_pat", "ghp_xxxxxxxxxxxx")
	oldCopy, _ := os.ReadFile(v)

	mustRun(t, "keygen", "-o", filepath.Join(dir, "c6.key"))
	pub6 := filepath.Join(dir, "c6.pub")

	out := mustCLI(t, "", "add-contact", "-vault", v, "-contact", "Frank="+pub6)
	if !strings.Contains(out, "contact 6") || !strings.Contains(out, "3 of 6") || !strings.Contains(out, "share set 2") ||
		!strings.Contains(out, "does not revoke") {
		t.Fatalf("add-contact output:\n%s", out)
	}
	fp := strings.TrimSpace(out[strings.Index(out, "trust: ")+len("trust: "):])
	fp = strings.SplitN(fp, "\n", 2)[0]

	list := mustCLI(t, "", "contacts", "-vault", v)
	if !strings.Contains(list, "3 of 6") || !strings.Contains(list, "Frank") || !strings.Contains(list, fp) ||
		!strings.Contains(list, "Alice") {
		t.Fatalf("contacts output (fingerprint %q):\n%s", fp, list)
	}
	if got := mustCLI(t, "", "get", "-vault", v, "github_pat"); got != "ghp_xxxxxxxxxxxx\n" {
		t.Fatalf("item after add-contact = %q", got)
	}
	if out := mustCLI(t, "", "verify", v); !strings.Contains(out, "3 signed events") || !strings.Contains(out, "3 of 6") {
		t.Fatalf("verify:\n%s", out)
	}

	// The new contact helps recover, with two old contacts, using the new file.
	base := filepath.Join(dir, "rec")
	mustCLI(t, "", "recover-request", "-vault", v, "-o", base)
	var share []string
	for _, n := range []int{6, 1, 4} {
		ret := filepath.Join(dir, "ret"+string(rune('0'+n))+".json")
		mustCLI(t, "", "release-share", "-vault", v, "-key", filepath.Join(dir, "c"+string(rune('0'+n))+".key"),
			"-request", base+".request", "-o", ret, "-y")
		share = append(share, "-share", ret)
	}
	back := filepath.Join(dir, "back.fsv")
	mustCLI(t, "", append([]string{"recover", "-vault", v, "-key", base + ".key", "-request", base + ".request", "-o", back}, share...)...)
	if got := mustCLI(t, "", "get", "-vault", back, "github_pat"); got != "ghp_xxxxxxxxxxxx\n" {
		t.Fatalf("recovered item = %q", got)
	}

	// A contact still holding the previous copy gets a clear refusal for a set-2 request.
	oldPath := filepath.Join(dir, "old.fsv")
	os.WriteFile(oldPath, oldCopy, 0o600)
	_, _, err := runCLI(testPass, "", "release-share", "-vault", oldPath, "-key", filepath.Join(dir, "c1.key"),
		"-request", base+".request", "-o", filepath.Join(dir, "stale.json"), "-y")
	if err == nil || !strings.Contains(err.Error(), "share set") {
		t.Fatalf("stale vault copy: %v", err)
	}
}

func TestAddContactChangesThresholdAndRefusesBadInput(t *testing.T) {
	t.Parallel()
	dir, v := newVault(t)
	mustRun(t, "keygen", "-o", filepath.Join(dir, "c6.key"))
	pub6 := filepath.Join(dir, "c6.pub")
	pubs := []string{filepath.Join(dir, "c1.pub")}
	before, _ := os.ReadFile(v)

	cases := map[string][]string{
		"duplicate key":      {"add-contact", "-vault", v, "-contact", "Dup=" + pubs[0]},
		"threshold too high": {"add-contact", "-vault", v, "-contact", "F=" + pub6, "-t", "7"},
		"threshold one":      {"add-contact", "-vault", v, "-contact", "F=" + pub6, "-t", "1"},
		"missing public key": {"add-contact", "-vault", v, "-contact", "F=" + filepath.Join(dir, "none.pub")},
		"no contact flag":    {"add-contact", "-vault", v},
		"malformed contact":  {"add-contact", "-vault", v, "-contact", "novalue"},
		"negative threshold": {"add-contact", "-vault", v, "-contact", "F=" + pub6, "-t", "-1"},
	}
	for name, args := range cases {
		if _, _, err := runCLI(testPass, "", args...); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, _, err := runCLI("wrong passphrase", "", "add-contact", "-vault", v, "-contact", "F="+pub6); err == nil {
		t.Error("wrong passphrase accepted")
	}
	if after, _ := os.ReadFile(v); !bytes.Equal(before, after) {
		t.Fatal("a refused add-contact changed the vault")
	}

	out := mustCLI(t, "", "add-contact", "-vault", v, "-contact", "Frank="+pub6, "-t", "4")
	if !strings.Contains(out, "4 of 6") {
		t.Fatalf("output:\n%s", out)
	}
	if list := mustCLI(t, "", "contacts", "-vault", v); !strings.Contains(list, "4 of 6") {
		t.Fatalf("contacts:\n%s", list)
	}
}
