package test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseCandidateFiles(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("../scripts/build-release.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(script)
	for _, required := range []string{
		"UAT",
		"sha256",
		"source_commit",
		"go version",
		"wds_manifest=wds.manifest",
		"foreversafe-hosted",
		"ForeverSafe.app",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("release script missing %q", required)
		}
		verifier, err := os.ReadFile("../scripts/verify-release-candidate.sh")
		if err != nil {
			t.Fatal(err)
		}
		for _, required := range []string{"SHA256SUMS", "shasum", "sha256sum", "provenance.txt"} {
			if !strings.Contains(string(verifier), required) {
				t.Fatalf("release verifier missing %q", required)
			}
		}
	}

	makefile, err := os.ReadFile("../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(makefile), "release-candidate") {
		t.Fatal("Makefile missing release-candidate target")
	}
}

func TestReleaseVerifierRejectsTamperedArtifact(t *testing.T) {
	t.Parallel()

	candidate := t.TempDir()
	artifacts := filepath.Join(candidate, "artifacts")
	provenance := filepath.Join(candidate, "provenance")
	if err := os.MkdirAll(artifacts, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(provenance, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(provenance, "provenance.txt"), []byte("label=UAT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	artifact := filepath.Join(artifacts, "example.bin")
	if err := os.WriteFile(artifact, []byte("original"), 0o755); err != nil {
		t.Fatal(err)
	}

	var sumTool string
	var sumArgs []string
	if _, err := exec.LookPath("shasum"); err == nil {
		sumTool = "shasum"
		sumArgs = []string{"-a", "256"}
	} else if _, err := exec.LookPath("sha256sum"); err == nil {
		sumTool = "sha256sum"
	} else {
		t.Skip("no SHA-256 tool available")
	}
	sumArgs = append(sumArgs, "example.bin")
	sum := exec.Command(sumTool, sumArgs...)
	sum.Dir = artifacts
	output, err := sum.Output()
	if err != nil {
		t.Fatalf("failed to create checksum: %v", err)
	}
	if err := os.WriteFile(filepath.Join(artifacts, "SHA256SUMS"), output, 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("../scripts/verify-release-candidate.sh", candidate)
	cmd.Dir = filepath.Join("..", "test")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("initial verification failed: %v\n%s", err, output)
	}

	if err := os.WriteFile(artifact, []byte("tampered"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command("../scripts/verify-release-candidate.sh", candidate)
	cmd.Dir = filepath.Join("..", "test")
	if output, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("tampered artifact unexpectedly verified:\n%s", output)
	}
}

func TestReleaseSignerRequiresApprovedIdentity(t *testing.T) {
	t.Parallel()

	cmd := exec.Command("../scripts/sign-release-candidate.sh", t.TempDir())
	cmd.Dir = filepath.Join("..", "test")
	cmd.Env = append(os.Environ(), "FOREVERSAFE_SIGNING_KEY_FINGERPRINT=")
	output, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("signing without an approved key unexpectedly succeeded:\n%s", output)
	}
	if !strings.Contains(string(output), "FOREVERSAFE_SIGNING_KEY_FINGERPRINT") {
		t.Fatalf("missing external identity blocker: %s", output)
	}
}
