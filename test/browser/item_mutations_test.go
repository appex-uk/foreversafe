package webtest

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/browsertest"
)

func TestItemRenameAndRemove(t *testing.T) {
	raw := browsertest.Run(t, buildSite(t, true), "item_mutations.mjs")
	var r struct {
		RenameOccupied struct {
			Error string   `json:"error"`
			Open  bool     `json:"open"`
			Rows  []string `json:"rows"`
		} `json:"renameOccupied"`
		RenameEmpty      string   `json:"renameEmpty"`
		Renamed          []string `json:"renamed"`
		RemoveHeading    string   `json:"removeHeading"`
		AfterCancel      []string `json:"afterCancel"`
		AfterRemove      []string `json:"afterRemove"`
		AfterReload      []string `json:"afterReload"`
		AuditAfterReload []string `json:"auditAfterReload"`
		ValueKept        string   `json:"valueKept"`
		HiddenButVisible []string `json:"hiddenButVisible"`
		Violations       []string `json:"violations"`
		Exceptions       []string `json:"exceptions"`
		ConsoleErrors    []string `json:"consoleErrors"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.RenameOccupied.Error, "already exists") || !r.RenameOccupied.Open || !slices.Equal(r.RenameOccupied.Rows, []string{"old", "taken"}) {
		t.Errorf("occupied rename: %+v", r.RenameOccupied)
	}
	if r.RenameEmpty != "Enter a new name." {
		t.Errorf("empty rename = %q", r.RenameEmpty)
	}
	if !slices.Equal(r.Renamed, []string{"new-name", "taken"}) {
		t.Errorf("renamed: %v", r.Renamed)
	}
	if r.RemoveHeading != "Remove “taken”?" {
		t.Errorf("remove heading = %q", r.RemoveHeading)
	}
	if !slices.Equal(r.AfterCancel, []string{"new-name", "taken"}) {
		t.Errorf("cancel remove: %v", r.AfterCancel)
	}
	if !slices.Equal(r.AfterRemove, []string{"new-name"}) || !slices.Equal(r.AfterReload, []string{"new-name"}) {
		t.Errorf("remove/reload: %v %v", r.AfterRemove, r.AfterReload)
	}
	if r.ValueKept != "keep-me" {
		t.Errorf("renamed item lost its value: %q", r.ValueKept)
	}
	if !slices.ContainsFunc(r.AuditAfterReload, func(row string) bool {
		return strings.Contains(row, "Item renamed") && strings.Contains(row, "old") && strings.Contains(row, "new-name")
	}) || !slices.ContainsFunc(r.AuditAfterReload, func(row string) bool {
		return strings.Contains(row, "Item removed") && strings.Contains(row, "taken")
	}) || slices.ContainsFunc(r.AuditAfterReload, func(row string) bool {
		return strings.Contains(row, "keep-me")
	}) {
		t.Errorf("audit after reload: %v", r.AuditAfterReload)
	}
	if len(r.HiddenButVisible) != 0 {
		t.Errorf("elements with [hidden] are showing: %v", r.HiddenButVisible)
	}
	if len(r.Violations) != 0 || len(r.Exceptions) != 0 || len(r.ConsoleErrors) != 0 {
		t.Errorf("violations %v, exceptions %v, console errors %v", r.Violations, r.Exceptions, r.ConsoleErrors)
	}
}
