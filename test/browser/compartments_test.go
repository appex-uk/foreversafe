package webtest

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/browsertest"
)

func TestVaultCreationOwnerResponsibilityAcknowledgesFutureBackup(t *testing.T) {
	t.Parallel()

	html, err := os.ReadFile("../../web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), "I acknowledge that I should regularly save my owner key file and passphrase in separate safe places.") {
		t.Fatal("vault creation responsibility wording does not acknowledge regular backup")
	}
	if strings.Contains(string(html), "I have saved my owner key file and passphrase in at least two separate safe places.") {
		t.Fatal("vault creation still claims the owner has already saved the key and passphrase")
	}
}

func TestOwnerCompromiseRotationControl(t *testing.T) {
	t.Parallel()
	html, err := os.ReadFile("../../web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	js, err := os.ReadFile("../../web/items-view.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), `id="owner-compromise-passphrase"`) ||
		!strings.Contains(string(html), `id="owner-compromise-submit"`) {
		t.Fatal("owner compromise rotation controls are missing")
	}
	if !strings.Contains(string(js), `fullOwnerCompromiseRotation`) {
		t.Fatal("owner compromise rotation behavior is missing")
	}
}

func TestHostedRelationshipOwnerRemovalControl(t *testing.T) {
	t.Parallel()

	html, err := os.ReadFile("../../web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	js, err := os.ReadFile("../../web/items-view.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), `id="private-account-remove"`) {
		t.Fatal("hosted relationship owner removal control is missing")
	}
	if !strings.Contains(string(js), `method: "DELETE"`) ||
		!strings.Contains(string(js), "private-account-remove") {
		t.Fatal("hosted relationship removal behavior is missing")
	}
}

func TestCompartmentScreensAndLegacyMigration(t *testing.T) {
	raw := browsertest.Run(t, buildSite(t, true), "compartments.mjs")
	var r struct {
		MigratedHead      int      `json:"migratedHead"`
		HeadAfterReload   int      `json:"headAfterReload"`
		Initial           []string `json:"initial"`
		Names             []string `json:"names"`
		WorkRows          []string `json:"workRows"`
		MovedRows         []string `json:"movedRows"`
		ReloadedRows      []string `json:"reloadedRows"`
		DuplicateRejected string   `json:"duplicateRejected"`
		MovedValue        string   `json:"movedValue"`
		AuditAfterReload  []string `json:"auditAfterReload"`
		FailedMigration   struct {
			Unsaved   bool `json:"unsaved"`
			Unchanged bool `json:"unchanged"`
		} `json:"failedMigration"`
		RetryHead  int      `json:"retryHead"`
		Exceptions []string `json:"exceptions"`
		Violations []string `json:"violations"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if r.MigratedHead != 2 || r.HeadAfterReload != 8 || !slices.Equal(r.Initial, []string{"personal"}) ||
		!slices.Equal(r.Names, []string{"personal", "office"}) {
		t.Errorf("migration or compartments: %+v", r)
	}
	if !slices.Equal(r.WorkRows, []string{"shared"}) || !slices.Equal(r.MovedRows, []string{"other", "shared"}) ||
		!slices.Equal(r.ReloadedRows, r.MovedRows) || !strings.Contains(r.DuplicateRejected, "already exists") ||
		r.MovedValue != "personal-value" {
		t.Errorf("item operations: %+v", r)
	}
	if !slices.ContainsFunc(r.AuditAfterReload, func(row string) bool {
		return strings.Contains(row, "Item moved") && strings.Contains(row, "shared") && strings.Contains(row, "personal") && strings.Contains(row, "work")
	}) || !slices.ContainsFunc(r.AuditAfterReload, func(row string) bool {
		return strings.Contains(row, "Compartment renamed") && strings.Contains(row, "work") && strings.Contains(row, "office")
	}) || !slices.ContainsFunc(r.AuditAfterReload, func(row string) bool {
		return strings.Contains(row, "Details not recorded")
	}) {
		t.Errorf("audit after reload: %v", r.AuditAfterReload)
	}
	if len(r.Exceptions) != 0 || len(r.Violations) != 0 {
		t.Errorf("browser exceptions %v, CSP violations %v", r.Exceptions, r.Violations)
	}
	if !r.FailedMigration.Unsaved || !r.FailedMigration.Unchanged || r.RetryHead != 2 {
		t.Errorf("migration persistence failure and retry: %+v", r.FailedMigration)
	}
}
