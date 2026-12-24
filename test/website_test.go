package test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebsiteBuildProducesStaticCloudflareOutput(t *testing.T) {
	t.Parallel()

	cmd := exec.Command("make", "website")
	cmd.Dir = ".."
	dist := t.TempDir()
	cmd.Env = append(os.Environ(), "WEBSITE_OUT="+dist)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make website: %v\n%s", err, output)
	}

	for _, name := range []string{
		"index.html",
		"_headers",
		"wds/wds.css",
		"wds/wds.js",
		"product/index.html",
		"downloads/index.html",
		"docs/index.html",
		"security/index.html",
	} {
		if _, err := os.Stat(filepath.Join(dist, name)); err != nil {
			t.Errorf("missing website output %s: %v", name, err)
		}
	}

	headers, err := os.ReadFile(filepath.Join(dist, "_headers"))
	if err == nil {
		for _, required := range []string{
			"Content-Security-Policy:",
			"Strict-Transport-Security:",
			"X-Content-Type-Options:",
			"Referrer-Policy:",
		} {
			if !strings.Contains(string(headers), required) {
				t.Errorf("_headers missing %q", required)
			}
		}
	}

	index, err := os.ReadFile(filepath.Join(dist, "index.html"))
	if err == nil {
		for _, required := range []string{
			`href="/wds/wds.css"`,
			`src="/wds/wds.js"`,
			"ForeverSafe",
			"UAT",
		} {
			if !strings.Contains(string(index), required) {
				t.Errorf("index.html missing %q", required)
			}
		}
	}
}
