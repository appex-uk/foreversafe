package test

import (
	"os"
	"strings"
	"testing"
)

func TestContainerPackagingFiles(t *testing.T) {
	t.Parallel()

	dockerfile, err := os.ReadFile("../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	text := string(dockerfile)
	for _, required := range []string{
		"FROM golang:",
		"go build",
		"USER ",
		"foreversafe-hosted",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Dockerfile missing %q", required)
		}
	}
	if strings.Contains(text, "password=") || strings.Contains(text, "FOREVERSAFE_HOSTED_POSTGRES_DSN=") {
		t.Fatal("Dockerfile must not embed hosted credentials")
	}

	compose, err := os.ReadFile("../compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	composeText := string(compose)
	for _, required := range []string{"postgres:", "hosted:", "web:", "pgdata:", "read_only:", "TLS"} {
		if !strings.Contains(composeText, required) {
			t.Fatalf("compose.yaml missing %q", required)
		}
	}
}

func TestHostedSmokeScript(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("../scripts/hosted-smoke.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(script)
	for _, required := range []string{
		"bootstrap-admin",
		"/live",
		"/ready",
		"/api/v1/auth/sessions",
		"pg_dump",
		"pg_restore",
		"down",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("hosted smoke script missing %q", required)
		}
	}

	makefile, err := os.ReadFile("../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(makefile), "hosted-smoke") {
		t.Fatal("Makefile missing hosted-smoke target")
	}
}

func TestZAPBaselineScansStaticWebService(t *testing.T) {
	t.Parallel()

	workflow, err := os.ReadFile("../.github/workflows/zap-baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	compose, err := os.ReadFile("../compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	rules, err := os.ReadFile("../.zap/rules.tsv")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		source string
		want   string
	}{
		{"Compose publishes the static service on its scan port", string(compose), `"127.0.0.1:8081:8081"`},
		{"workflow scans the static service", string(workflow), "target: 'http://localhost:8081'"},
		{"workflow still fails on unreviewed findings", string(workflow), "fail_action: true"},
		{"public static content cache finding is ignored", string(rules), "10049\tIGNORE\t"},
		{"integrity pin Base64 finding is ignored", string(rules), "10094\tIGNORE\t"},
		{"scanner request metadata finding is ignored", string(rules), "90005\tIGNORE\t"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if !strings.Contains(tt.source, tt.want) {
				t.Errorf("required ZAP configuration %q is missing", tt.want)
			}
		})
	}
}
