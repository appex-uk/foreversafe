package api_test

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The contract promises (docs/hosted-api.md section 12) that no operation can carry vault secrets, that object
// bodies are raw bytes, and that every mutation is idempotent and every operation fails closed. The checks
// scan the YAML by indentation so the test needs no YAML dependency.

type operation struct {
	path, method, id string
	lines            []string
}

func operations(t *testing.T) []operation {
	t.Helper()
	data, err := os.ReadFile("vaultapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var ops []operation
	inPaths := false
	var path string
	var cur *operation
	method := regexp.MustCompile(`^    (get|put|post|delete):\s*$`)
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case line == "paths:":
			inPaths = true
			continue
		case !strings.HasPrefix(line, " ") && line != "" && inPaths:
			inPaths = false
		}
		if !inPaths {
			continue
		}
		if strings.HasPrefix(line, "  /") {
			path = strings.TrimSuffix(strings.TrimSpace(line), ":")
			cur = nil
			continue
		}
		if m := method.FindStringSubmatch(line); m != nil {
			ops = append(ops, operation{path: path, method: m[1]})
			cur = &ops[len(ops)-1]
			continue
		}
		if cur != nil {
			cur.lines = append(cur.lines, line)
			if id, ok := strings.CutPrefix(strings.TrimSpace(line), "operationId: "); ok {
				cur.id = id
			}
		}
		_ = cur
	}
	return ops
}

func (o operation) text() string { return strings.Join(o.lines, "\n") }

func TestEveryOperationIsNamedAndFailsClosed(t *testing.T) {
	t.Parallel()
	ops := operations(t)
	if len(ops) < 19 {
		t.Fatalf("found %d operations, expected the full contract", len(ops))
	}
	seen := map[string]bool{}
	for _, o := range ops {
		if !regexp.MustCompile(`^[a-z][A-Za-z]+V1$`).MatchString(o.id) || seen[o.id] {
			t.Errorf("%s %s: operationId %q is missing, malformed or duplicated", o.method, o.path, o.id)
		}
		seen[o.id] = true
		for _, code := range []string{`"401"`, `"429"`, `"503"`} {
			if !strings.Contains(o.text(), code) {
				t.Errorf("%s: no %s response; an operation must be able to deny, throttle and fail closed", o.id, code)
			}
		}
	}
}

func TestEveryMutationIsIdempotent(t *testing.T) {
	t.Parallel()
	for _, o := range operations(t) {
		if o.method == "get" || o.id == "lookupAccountV1" { // the lookup changes nothing
			continue
		}
		if !strings.Contains(o.text(), "parameters/IdempotencyKey") {
			t.Errorf("%s changes state without an Idempotency-Key", o.id)
		}
		if !strings.Contains(o.text(), "parameters/CsrfToken") {
			t.Errorf("%s changes state without the CSRF token parameter", o.id)
		}
	}
}

func TestNoFieldCanCarryVaultSecrets(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("vaultapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	forbidden := regexp.MustCompile(`(?i)passphrase|password|secret|privatekey|private_key|keyfile|key_file|seed|plaintext|dek|credential`)
	key := regexp.MustCompile(`^\s*(?:- )?(?:name:\s*(\S+)|([A-Za-z][A-Za-z0-9_.-]*):\s*$)`)
	inProps := -1
	for i, line := range strings.Split(string(data), "\n") {
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if strings.TrimSpace(line) == "properties:" {
			inProps = indent
			continue
		}
		if inProps >= 0 && indent <= inProps && strings.TrimSpace(line) != "" {
			inProps = -1
		}
		m := key.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := m[1] + m[2]
		isParam := m[1] != ""
		if (inProps >= 0 || isParam) && forbidden.MatchString(name) {
			t.Errorf("line %d: field or parameter %q could carry vault secrets", i+1, name)
		}
	}
}

func TestEnrolmentPayloadsNeverEnterHostedContract(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("vaultapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ToLower(string(data))
	for _, forbidden := range []string{
		"enrolmentrequest", "enrolment_request", "accessbundle", "access_bundle",
		"checkcode", "check_code", "kempub", "sigpub", "keyfile", "key_file",
	} {
		if strings.Contains(text, forbidden) {
			t.Errorf("hosted contract contains enrolment payload field %q", forbidden)
		}
	}
}

func TestAuthenticationContractIsPresent(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("authapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, required := range []string{
		"/api/v1/auth/sessions:",
		"/api/v1/auth/local/sessions:",
		"/api/v1/auth/invitations/{token}/accept:",
		"/api/v1/auth/step-up-check:",
		"/api/v1/auth/passkeys/options:",
	} {
		if !strings.Contains(text, required) {
			t.Errorf("authentication contract missing %q", required)
		}
	}
}

func TestObjectBodiesAreRawBytes(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("vaultapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "application/vnd.foreversafe.object") {
		t.Fatal("the object media type is missing")
	}
	// A JSON-suffixed type would make the generated code re-serialise the stored bytes.
	if regexp.MustCompile(`application/vnd\.foreversafe\.[a-z.]*\+json`).MatchString(text) {
		t.Error("object bodies must not use a JSON-suffixed media type")
	}
	if !strings.Contains(text, "format: binary") {
		t.Error("the opaque body schema must be binary")
	}
}
