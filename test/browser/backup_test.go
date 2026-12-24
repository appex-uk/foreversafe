package webtest

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/browsertest"
)

type dialog struct {
	Heading     string `json:"heading"`
	Body        string `json:"body"`
	StoreBefore int    `json:"storeBefore"`
}

type promptState struct {
	Shown  bool   `json:"shown"`
	Reason string `json:"reason"`
}

func TestBackupAndImport(t *testing.T) {
	raw := browsertest.Run(t, buildSite(t, true), "backup.mjs")
	var r struct {
		NeverBackedUp, Dismissed, AfterFirstChange, AfterSecondChange, DismissedAgain, AfterThirdChange promptState
		MidIsStored, MidMarked, NewestIsStored                                                          bool
		HeadsAdvance                                                                                    []int      `json:"headsAdvance"`
		ListBackedUp                                                                                    [][]string `json:"listBackedUp"`
		ListPending                                                                                     string     `json:"listPending"`
		ExportIsStored                                                                                  bool       `json:"exportIsStored"`
		ListAfterExport                                                                                 string     `json:"listAfterExport"`
		ImportEnabled                                                                                   bool       `json:"importEnabled"`
		Rollback, Fork, RollbackOlder, Newer, RollbackAfterDelete                                       dialog
		AfterCancel                                                                                     struct {
			SameStore bool `json:"sameStore"`
			HeadSeq   int  `json:"headSeq"`
		} `json:"afterCancel"`
		SameCopy struct {
			Toast      string `json:"toast"`
			ModalShown bool   `json:"modalShown"`
			Unchanged  bool   `json:"unchanged"`
		} `json:"sameCopy"`
		AfterForkCancel bool `json:"afterForkCancel"`
		RolledBack      struct {
			IsMid  bool   `json:"isMid"`
			Name   string `json:"name"`
			Marked bool   `json:"marked"`
		} `json:"rolledBack"`
		AfterNewer struct {
			IsNewest bool `json:"isNewest"`
		} `json:"afterNewer"`
		WhileOpen struct {
			ModalShown bool `json:"modalShown"`
			Unchanged  bool `json:"unchanged"`
		} `json:"whileOpen"`
		Junk struct {
			Toast     string `json:"toast"`
			Unchanged bool   `json:"unchanged"`
		} `json:"junk"`
		Restored struct {
			Name       string `json:"name"`
			IsNewest   bool   `json:"isNewest"`
			Marked     bool   `json:"marked"`
			HasKeyFile string `json:"hasKeyFile"`
		} `json:"restored"`
		NothingStored    int          `json:"nothingStored"`
		HiddenButVisible []string     `json:"hiddenButVisible"`
		Violations       []string     `json:"violations"`
		Exceptions       []string     `json:"exceptions"`
		ConsoleErrors    []string     `json:"consoleErrors"`
		Requests         []appRequest `json:"requests"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}

	// The prompt follows every change; dismissing never blocks and never lasts past the next change.
	if !r.NeverBackedUp.Shown || !strings.Contains(r.NeverBackedUp.Reason, "never been saved to a file") {
		t.Errorf("a vault with no backup should prompt: %+v", r.NeverBackedUp)
	}
	if r.Dismissed.Shown {
		t.Errorf("dismissed prompt still shown: %+v", r.Dismissed)
	}
	if !r.AfterFirstChange.Shown {
		t.Errorf("a change should bring the prompt back: %+v", r.AfterFirstChange)
	}
	if !r.AfterSecondChange.Shown || !strings.HasPrefix(r.AfterSecondChange.Reason, "1 change since your last backup") {
		t.Errorf("after the second change: %+v", r.AfterSecondChange)
	}
	if r.DismissedAgain.Shown {
		t.Errorf("dismissed again but shown: %+v", r.DismissedAgain)
	}
	if !r.AfterThirdChange.Shown || !strings.HasPrefix(r.AfterThirdChange.Reason, "2 changes since your last backup") {
		t.Errorf("after the third change: %+v", r.AfterThirdChange)
	}
	if !r.MidIsStored || !r.MidMarked || !r.NewestIsStored || len(r.HeadsAdvance) != 2 || r.HeadsAdvance[1] != r.HeadsAdvance[0]+2 {
		t.Errorf("backups must be the stored bytes and recorded: mid %v marked %v newest %v heads %v", r.MidIsStored, r.MidMarked, r.NewestIsStored, r.HeadsAdvance)
	}
	if len(r.ListBackedUp) != 1 || r.ListBackedUp[0][5] != "Backed up" {
		t.Errorf("list after backup: %v", r.ListBackedUp)
	}
	if r.ListPending != "1 change not backed up" || !r.ExportIsStored || r.ListAfterExport != "Backed up" {
		t.Errorf("export: pending %q, export is stored %v, after %q", r.ListPending, r.ExportIsStored, r.ListAfterExport)
	}

	// Import.
	if !r.ImportEnabled {
		t.Error("import should be enabled once the module has started")
	}
	if !strings.Contains(r.Rollback.Heading, "older than one you have already seen") || !strings.Contains(r.Rollback.Body, "replaces the copy stored in this browser") {
		t.Errorf("rollback dialog: %+v", r.Rollback)
	}
	if !r.AfterCancel.SameStore {
		t.Errorf("cancelling must change nothing: %+v", r.AfterCancel)
	}
	if !strings.Contains(r.SameCopy.Toast, "Already in this browser") || r.SameCopy.ModalShown || !r.SameCopy.Unchanged {
		t.Errorf("same copy: %+v", r.SameCopy)
	}
	if !strings.Contains(r.Fork.Heading, "different history") || !r.AfterForkCancel {
		t.Errorf("fork: %+v, store unchanged %v", r.Fork, r.AfterForkCancel)
	}
	if !strings.Contains(r.RollbackOlder.Heading, "older than one you have already seen") || !r.RolledBack.IsMid || r.RolledBack.Name != "Personal" || !r.RolledBack.Marked {
		t.Errorf("confirmed rollback: %+v %+v", r.RollbackOlder, r.RolledBack)
	}
	if !strings.Contains(r.Newer.Heading, "Replace the stored copy with this newer one") || !r.AfterNewer.IsNewest {
		t.Errorf("newer copy: %+v, stored is newest %v", r.Newer, r.AfterNewer.IsNewest)
	}
	if r.WhileOpen.ModalShown || !r.WhileOpen.Unchanged {
		t.Errorf("an open vault must not be replaced: %+v", r.WhileOpen)
	}
	if !strings.Contains(r.Junk.Toast, "not a vault or key file") || !r.Junk.Unchanged {
		t.Errorf("junk: %+v", r.Junk)
	}
	if x := r.Restored; x.Name != "newest" || !x.IsNewest || !x.Marked || x.HasKeyFile != "Not stored" {
		t.Errorf("restored: %+v", x)
	}
	if !strings.Contains(r.RollbackAfterDelete.Heading, "older than one you have already seen") || strings.Contains(r.RollbackAfterDelete.Body, "replaces the copy") || r.NothingStored != 0 {
		t.Errorf("older copy after delete: %+v, stored %d", r.RollbackAfterDelete, r.NothingStored)
	}

	if len(r.HiddenButVisible) != 0 {
		t.Errorf("elements with [hidden] are showing: %v", r.HiddenButVisible)
	}
	if len(r.Violations) != 0 || len(r.Exceptions) != 0 || len(r.ConsoleErrors) != 0 {
		t.Errorf("violations %v, exceptions %v, console errors %v", r.Violations, r.Exceptions, r.ConsoleErrors)
	}
	for _, q := range r.Requests {
		if q.Method != "GET" || q.Failed || q.HasBody || (status(q) != 200 && status(q) != 304) || !strings.HasPrefix(q.URL, "/") || strings.Contains(q.URL, "?") {
			t.Errorf("unexpected request %+v", q)
		}
	}
}
