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
