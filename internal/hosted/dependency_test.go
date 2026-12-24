package hosted

import (
	"os/exec"
	"strings"
	"testing"
)

func TestHostedDependencyBoundary(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", "./internal/hosted")
	cmd.Dir = "../.."
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		for _, forbidden := range []string{
			"github.com/appexuk/foreversafe/internal/crypto",
			"github.com/appexuk/foreversafe/internal/vault",
			"github.com/appexuk/foreversafe/internal/app",
			"github.com/appexuk/foreversafe/internal/shamir",
			"crypto/hpke",
			"crypto/mlkem",
			"crypto/hkdf",
		} {
			if line == forbidden || strings.HasPrefix(line, forbidden+"/") {
				t.Fatalf("hosted package imports forbidden dependency %q", line)
			}
		}
	}
}
