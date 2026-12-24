package test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebsitePublishesCuratedDocumentation(t *testing.T) {
	t.Parallel()

	dist := t.TempDir()
	cmd := exec.Command("make", "website-check")
	cmd.Dir = ".."
	cmd.Env = append(os.Environ(), "WEBSITE_OUT="+dist)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("make website-check: %v\n%s", err, output)
	}

	for _, tc := range []struct {
		file string
		want []string
	}{
		{"docs/index.html", []string{`href="/docs/getting-started/"`, `href="/docs/user-guide/"`, `href="/docs/enrolment/"`, "Draft"}},
		{"docs/getting-started/index.html", []string{`<h1 id="getting-started">Getting started</h1>`, `<strong>owner key file and its passphrase</strong>`, `href="/docs/user-guide/#recovery-contacts"`}},
		{"docs/server/index.html", []string{"not published on this site"}},
	} {
		content, err := os.ReadFile(filepath.Join(dist, tc.file))
		if err != nil {
			t.Errorf("read %s: %v", tc.file, err)
			continue
		}
		for _, want := range tc.want {
			if !strings.Contains(string(content), want) {
				t.Errorf("%s missing %q", tc.file, want)
			}
		}
	}
	for _, path := range []string{"docs/release-runbook/index.html", "docs/phases"} {
		if _, err := os.Stat(filepath.Join(dist, path)); !os.IsNotExist(err) {
			t.Errorf("excluded path %s exists or cannot be checked: %v", path, err)
		}
	}

	broken := `<a href="/docs/missing/">missing</a><a href="/docs/user-guide/#missing">missing heading</a>`
	if err := os.WriteFile(filepath.Join(dist, "broken.html"), []byte(broken), 0o644); err != nil {
		t.Fatal(err)
	}
	check := exec.Command("./website/scripts/check.sh")
	check.Dir = ".."
	check.Env = append(os.Environ(), "WEBSITE_OUT="+dist)
	output, err := check.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "/docs/missing/") || !strings.Contains(string(output), "/docs/user-guide/#missing") {
		t.Errorf("link checker did not report both missing targets: %v\n%s", err, output)
	}

	build := exec.Command("./website/scripts/build.sh")
	build.Dir = ".."
	build.Env = append(os.Environ(), "WEBSITE_OUT="+dist)
	if output, err := build.CombinedOutput(); err == nil {
		t.Errorf("build unexpectedly accepted nonempty output: %s", output)
	}
	if content, err := os.ReadFile(filepath.Join(dist, "broken.html")); err != nil || string(content) != broken {
		t.Errorf("existing output was changed: %q, %v", content, err)
	}
}
