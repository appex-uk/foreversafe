package webtest

import (
	"encoding/json"
	"io/fs"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/browsertest"
)

// TestFullScenarioThroughTheUI is the headline claim end to end: 3-of-5 recovery of a vault with no owner key,
// using only the vault file and three contacts, while the page talks to nobody but its own static file server.
func TestFullScenarioThroughTheUI(t *testing.T) {
	root := buildSite(t, true)
	raw := browsertest.Run(t, root, "e2e.mjs")
	var r struct {
		Created                 struct{ Policy string } `json:"created"`
		FifthFingerprintMatches bool                    `json:"fifthFingerprintMatches"`
		PolicyAfterAdd          string                  `json:"policyAfterAdd"`
		Slot1, Slot3, Slot5     string
		Recovered               struct {
			Name     string `json:"name"`
			Policy   string `json:"policy"`
			Contacts int    `json:"contacts"`
			Secret   string `json:"secret"`
		} `json:"recovered"`
		StoredPlaintext []string `json:"storedPlaintext"`
		PageText        []string `json:"pageText"`
		Violations      []string `json:"violations"`
		Exceptions      []string `json:"exceptions"`
		ConsoleErrors   []string `json:"consoleErrors"`
		Requests        []struct {
			Method  string `json:"method"`
			URL     string `json:"url"`
			Status  *int   `json:"status"`
			Failed  bool   `json:"failed"`
			HasBody bool   `json:"hasBody"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}

	if r.Created.Policy != "3 of 4 recovery contacts" || !r.FifthFingerprintMatches || r.PolicyAfterAdd != "3 of 5 recovery contacts" {
		t.Errorf("setup: %+v, fifth fingerprint matches %v, policy after add %q", r.Created, r.FifthFingerprintMatches, r.PolicyAfterAdd)
	}
	if r.Slot1 != "Contact 1 of 5" || r.Slot3 != "Contact 3 of 5" || r.Slot5 != "Contact 5 of 5" {
		t.Errorf("slots: %q %q %q", r.Slot1, r.Slot3, r.Slot5)
	}
	if r.Recovered.Name != "Recovered family vault" || r.Recovered.Policy != "3 of 5 recovery contacts" || r.Recovered.Contacts != 5 ||
		r.Recovered.Secret != "e2e-secret-ghp_7f3a9c51d2b84e60" {
		t.Errorf("recovered: %+v", r.Recovered)
	}
	if len(r.StoredPlaintext) != 0 || len(r.PageText) != 0 {
		t.Errorf("a passphrase or secret was found in storage %v or on the page %v", r.StoredPlaintext, r.PageText)
	}
	if len(r.Violations) != 0 || len(r.Exceptions) != 0 || len(r.ConsoleErrors) != 0 {
		t.Errorf("violations %v, exceptions %v, console errors %v", r.Violations, r.Exceptions, r.ConsoleErrors)
	}

	// The network: every request is a GET with no body, for a file this site serves, with no query string.
	served := map[string]bool{"/": true}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(root, p)
			served["/"+filepath.ToSlash(rel)] = true
		}
		return nil
	})
	if len(r.Requests) == 0 {
		t.Fatal("no requests were recorded")
	}
	for _, q := range r.Requests {
		u, err := url.Parse(q.URL)
		if err != nil {
			t.Errorf("bad URL %q", q.URL)
			continue
		}
		if q.Method != "GET" || q.HasBody || q.Failed || u.RawQuery != "" || u.Fragment != "" || !served[u.Path] || u.Host != "127.0.0.1:"+u.Port() || u.Scheme != "http" {
			t.Errorf("unexpected request %+v", q)
		}
		for _, secret := range []string{"passphrase", "e2e-secret", "ghp_"} {
			if strings.Contains(strings.ToLower(q.URL), secret) {
				t.Errorf("request URL leaks %q: %s", secret, q.URL)
			}
		}
	}
}
