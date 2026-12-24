// Package browsertest runs Node scripts that drive a real headless browser
// against the real ForeverSafe web server. It is for tests only.
//
// A script is run as `node SCRIPT BASE_URL WORKDIR [ARGS...]` and must print
// either one line "RESULT:<json>" with what it observed, or "SKIP:<reason>"
// when it cannot run (for example, no browser is installed). The Go test then
// makes the assertions, so each fact has one source of truth.
package browsertest

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/appexuk/foreversafe/internal/webserver"
)

// Run serves root on a free loopback port with the production server, runs
// the script and returns its RESULT JSON. It skips the test when Node or a
// browser is missing.
func Run(t *testing.T, root, script string, args ...string) json.RawMessage {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}

	cfg := webserver.Default()
	cfg.Root, cfg.Address = root, "127.0.0.1:0"
	app, err := webserver.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := app.Listen()
	if err != nil {
		t.Fatal(err)
	}
	go app.Serve(ln)
	t.Cleanup(func() { app.Stop() })

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	argv := append([]string{script, "http://" + ln.Addr().String(), t.TempDir()}, args...)
	cmd := exec.CommandContext(ctx, node, argv...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	if err != nil {
		t.Fatalf("node %s failed: %v\nstdout:\n%s\nstderr:\n%s", script, err, stdout, stderr.String())
	}
	var result string
	for _, line := range strings.Split(string(stdout), "\n") {
		if reason, ok := strings.CutPrefix(line, "SKIP:"); ok {
			t.Skip(reason)
		}
		if r, ok := strings.CutPrefix(line, "RESULT:"); ok {
			result = r
		}
	}
	if result == "" {
		t.Fatalf("no RESULT line from %s:\n%s\nstderr:\n%s", script, stdout, stderr.String())
	}
	return json.RawMessage(result)
}
