package webtest

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/browsertest"
)

type itemsResult struct {
	Empty struct {
		EmptyShown  bool `json:"emptyShown"`
		TableHidden bool `json:"tableHidden"`
	} `json:"empty"`
	AuditInitial struct {
		Rows  []string `json:"rows"`
		Times []string `json:"times"`
		Note  string   `json:"note"`
	} `json:"auditInitial"`
	AuditAfterAdd struct {
		Rows []string `json:"rows"`
		Text string   `json:"text"`
	} `json:"auditAfterAdd"`
	AuditClearedOnClose bool `json:"auditClearedOnClose"`
	AuditClearedOnLock  bool `json:"auditClearedOnLock"`
	ScopedAuditBlocked  bool `json:"scopedAuditBlocked"`
	AddForm             struct {
		Heading       string `json:"heading"`
		PasswordShown bool   `json:"passwordShown"`
		NoteShown     bool   `json:"noteShown"`
		FileShown     bool   `json:"fileShown"`
		PasswordType  string `json:"passwordType"`
	} `json:"addForm"`
	AddValidation   []string `json:"addValidation"`
	ShowWhileTyping string   `json:"showWhileTyping"`
	AfterAdd        struct {
		Rows        [][]string `json:"rows"`
		Leaks       []string   `json:"leaks"`
		FormCleared string     `json:"formCleared"`
	} `json:"afterAdd"`
	AfterAll struct {
		Rows  [][]string `json:"rows"`
		Leaks []string   `json:"leaks"`
	} `json:"afterAll"`
	Duplicate struct {
		Error string `json:"error"`
		Open  bool   `json:"open"`
		Rows  int    `json:"rows"`
	} `json:"duplicate"`
	DuplicateStoreSame bool `json:"duplicateStoreSame"`

	ViewPassword struct {
		Heading           string `json:"heading"`
		Kind              string `json:"kind"`
		SecretShown       bool   `json:"secretShown"`
		NoteHidden        bool   `json:"noteHidden"`
		HasValueAttribute bool   `json:"hasValueAttribute"`
		Text              string `json:"text"`
		IconsRendered     bool   `json:"iconsRendered"`
	} `json:"viewPassword"`
	LeaksWhileHidden []string `json:"leaksWhileHidden"`
	RevealedShows    bool     `json:"revealedShows"`
	LeaksAfterHide   []string `json:"leaksAfterHide"`
	Copied           string   `json:"copied"`
	LeaksAfterClose  []string `json:"leaksAfterClose"`
	SecretCleared    bool     `json:"secretCleared"`

	NoteHidden struct {
		Leaks      []string `json:"leaks"`
		TextHidden bool     `json:"textHidden"`
	} `json:"noteHidden"`
	NoteShown       string   `json:"noteShown"`
	NoteHiddenAgain []string `json:"noteHiddenAgain"`

	DocView struct {
		Kind           string `json:"kind"`
		Type           string `json:"type"`
		Size           string `json:"size"`
		DownloadShown  bool   `json:"downloadShown"`
		PasswordHidden bool   `json:"passwordHidden"`
	} `json:"docView"`
	DownloadExact bool `json:"downloadExact"`

	ReplaceForm struct {
		Heading      string `json:"heading"`
		NameReadonly bool   `json:"nameReadonly"`
		Name         string `json:"name"`
		Note         bool   `json:"note"`
		ValueEmpty   bool   `json:"valueEmpty"`
	} `json:"replaceForm"`
	AfterReplace struct {
		Rows  [][]string `json:"rows"`
		Leaks []string   `json:"leaks"`
	} `json:"afterReplace"`
	Heads struct {
		H0, H1, H3, H4 int
		HashesDiffer   bool `json:"hashesDiffer"`
	} `json:"heads"`

	AfterReload struct {
		Rows  [][]string `json:"rows"`
		Leaks []string   `json:"leaks"`
	} `json:"afterReload"`
	ReplacedValue   string `json:"replacedValue"`
	NoteAfterReload string `json:"noteAfterReload"`
	DocAfterReload  bool   `json:"docAfterReload"`

	Unsaved struct {
		Reason string   `json:"reason"`
		Rows   []string `json:"rows"`
	} `json:"unsaved"`
	StoreKeptTheOtherTab bool     `json:"storeKeptTheOtherTab"`
	UnsavedDownload      string   `json:"unsavedDownload"`
	StillUnsaved         bool     `json:"stillUnsaved"`
	LockWarning          string   `json:"lockWarning"`
	StillOpen            bool     `json:"stillOpen"`
	HiddenButVisible     []string `json:"hiddenButVisible"`

	Violations    []string     `json:"violations"`
	Exceptions    []string     `json:"exceptions"`
	ConsoleErrors []string     `json:"consoleErrors"`
	Requests      []appRequest `json:"requests"`
}

func TestItemScreens(t *testing.T) {
	raw := browsertest.Run(t, buildSite(t, true), "items.mjs")
	var r itemsResult
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	const secret1, secret2 = "ghp_FirstSecretValue_1234567890", "ghp_SecondSecretValue_0987654321"
	const note = "line one\nline two with ✓ and “quotes”\n\nline four"

	if !r.Empty.EmptyShown || !r.Empty.TableHidden {
		t.Errorf("empty vault: %+v", r.Empty)
	}
	if len(r.AuditInitial.Rows) < 2 || !strings.Contains(r.AuditInitial.Rows[len(r.AuditInitial.Rows)-1], "Vault created") ||
		!strings.Contains(r.AuditInitial.Note, "individual") || !strings.Contains(r.AuditInitial.Note, "private") ||
		!strings.Contains(r.AuditInitial.Note, "clock") || len(r.AuditInitial.Times) != len(r.AuditInitial.Rows) ||
		slices.Contains(r.AuditInitial.Times, "") || slices.Contains(r.AuditInitial.Times, "Invalid recorded time") {
		t.Errorf("initial audit history: %+v", r.AuditInitial)
	}
	if len(r.AuditAfterAdd.Rows) != len(r.AuditInitial.Rows)+1 || !strings.Contains(r.AuditAfterAdd.Rows[0], "Item created") ||
		strings.Contains(r.AuditAfterAdd.Text, secret1) || !strings.Contains(r.AuditAfterAdd.Rows[0], "github") {
		t.Errorf("audit after adding item: %+v", r.AuditAfterAdd)
	}
	if !r.AuditClearedOnClose || !r.AuditClearedOnLock || !r.ScopedAuditBlocked {
		t.Errorf("audit cleared on close = %v, on lock = %v, scoped access blocked = %v", r.AuditClearedOnClose, r.AuditClearedOnLock, r.ScopedAuditBlocked)
	}
	f := r.AddForm
	if f.Heading != "Add item" || !f.PasswordShown || f.NoteShown || f.FileShown || f.PasswordType != "password" || r.ShowWhileTyping != "text" {
		t.Errorf("add form: %+v, show while typing %q", f, r.ShowWhileTyping)
	}
	if !slices.Equal(r.AddValidation, []string{"Give the item a name.", "Enter the secret to store."}) {
		t.Errorf("add validation = %v", r.AddValidation)
	}

	// Adding.
	if !slices.EqualFunc(r.AfterAdd.Rows, [][]string{{"github", "Password"}}, slices.Equal[[]string]) || len(r.AfterAdd.Leaks) != 0 || r.AfterAdd.FormCleared != "" {
		t.Errorf("after adding a password: %+v", r.AfterAdd)
	}
	wantRows := [][]string{{"contract.bin", "Document"}, {"github", "Password"}, {"wifi", "Note"}}
	if !slices.EqualFunc(r.AfterAll.Rows, wantRows, slices.Equal[[]string]) || len(r.AfterAll.Leaks) != 0 {
		t.Errorf("after adding all three: %+v", r.AfterAll)
	}
	if !strings.Contains(r.Duplicate.Error, "already exists") || !r.Duplicate.Open || r.Duplicate.Rows != 3 || !r.DuplicateStoreSame {
		t.Errorf("duplicate: %+v, store unchanged %v", r.Duplicate, r.DuplicateStoreSame)
	}

	// Secrets are not in the page until revealed.
	vp := r.ViewPassword
	if vp.Heading != "github" || vp.Kind != "Password" || !vp.SecretShown || !vp.NoteHidden || vp.HasValueAttribute || strings.Contains(vp.Text, "ghp_") || !vp.IconsRendered {
		t.Errorf("password view: %+v", vp)
	}
	if len(r.LeaksWhileHidden) != 0 || len(r.LeaksAfterHide) != 0 || len(r.LeaksAfterClose) != 0 || !r.RevealedShows || !r.SecretCleared {
		t.Errorf("password hidden: while hidden %v, after hide %v, after close %v, revealed shows %v, cleared %v",
			r.LeaksWhileHidden, r.LeaksAfterHide, r.LeaksAfterClose, r.RevealedShows, r.SecretCleared)
	}
	if r.Copied != secret1 {
		t.Errorf("copied %q", r.Copied)
	}
	if len(r.NoteHidden.Leaks) != 0 || !r.NoteHidden.TextHidden || r.NoteShown != note || len(r.NoteHiddenAgain) != 0 {
		t.Errorf("note: hidden %+v, shown %q, hidden again %v", r.NoteHidden, r.NoteShown, r.NoteHiddenAgain)
	}
	dv := r.DocView
	if dv.Kind != "Document" || dv.Type == "" || dv.Size != "5.2 KiB" || !dv.DownloadShown || !dv.PasswordHidden || !r.DownloadExact {
		t.Errorf("document: %+v, download exact %v", dv, r.DownloadExact)
	}

	// Replacing.
	rf := r.ReplaceForm
	if rf.Heading != "Replace “github”" || !rf.NameReadonly || rf.Name != "github" || !rf.Note || !rf.ValueEmpty {
		t.Errorf("replace form: %+v", rf)
	}
	if !slices.EqualFunc(r.AfterReplace.Rows, wantRows, slices.Equal[[]string]) || len(r.AfterReplace.Leaks) != 0 {
		t.Errorf("after replace: %+v", r.AfterReplace)
	}
	h := r.Heads
	if h.H0 != 2 || h.H1 != 3 || h.H3 != 5 || h.H4 != 6 || !h.HashesDiffer {
		t.Errorf("every change must be one saved, signed event: %+v", h)
	}

	// Survives lock, reload and unlock, byte for byte.
	if !slices.EqualFunc(r.AfterReload.Rows, wantRows, slices.Equal[[]string]) || len(r.AfterReload.Leaks) != 0 {
		t.Errorf("after reload: %+v", r.AfterReload)
	}
	if !strings.Contains(r.ReplacedValue, "SecondSecretValue") && r.ReplacedValue != secret2 || r.NoteAfterReload != note || !r.DocAfterReload {
		t.Errorf("values after reload: %q, %q, document exact %v", r.ReplacedValue, r.NoteAfterReload, r.DocAfterReload)
	}

	// A different history saved first elsewhere: kept in memory, reported, never lost silently.
	if !strings.Contains(r.Unsaved.Reason, "different history") || !slices.Contains(r.Unsaved.Rows, "late") || !r.StoreKeptTheOtherTab {
		t.Errorf("unsaved change: %+v, store kept the other tab's version %v", r.Unsaved, r.StoreKeptTheOtherTab)
	}
	if r.UnsavedDownload != "foreversafe-vault" || !r.StillUnsaved {
		t.Errorf("unsaved banner: download %q, still unsaved after retry %v", r.UnsavedDownload, r.StillUnsaved)
	}
	if r.LockWarning != "Lock without saving the last change?" || !r.StillOpen {
		t.Errorf("lock with unsaved changes: warning %q, still open after cancel %v", r.LockWarning, r.StillOpen)
	}
	if len(r.HiddenButVisible) != 0 {
		t.Errorf("hidden elements still displayed: %v", r.HiddenButVisible)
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
