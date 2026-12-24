package webtest

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/browsertest"
)

type unlockOutcome struct {
	Form          *string  `json:"form"`
	Fields        []string `json:"fields"`
	Passphrase    string   `json:"passphrase"`
	StillOnUnlock bool     `json:"stillOnUnlock"`
	Unlocked      bool     `json:"unlocked"`
}

type createResult struct {
	Form struct {
		Rows            int      `json:"rows"`
		Thresholds      []string `json:"thresholds"`
		Selected        string   `json:"selected"`
		PasswordTypes   []string `json:"passwordTypes"`
		RememberChecked bool     `json:"rememberChecked"`
		RecoveryChecked bool     `json:"recoveryChecked"`
		RecoveryHidden  bool     `json:"recoveryHidden"`
	} `json:"form"`
	KeyHelp struct {
		Text        string `json:"text"`
		ContactLink string `json:"contactLink"`
	} `json:"keyHelp"`
	DraftPreserved bool `json:"draftPreserved"`
	Validation     struct {
		Errors      []string `json:"errors"`
		Focused     string   `json:"focused"`
		StillOnForm bool     `json:"stillOnForm"`
	} `json:"validation"`
	DuplicateKey         string   `json:"duplicateKey"`
	InvalidKey           string   `json:"invalidKey"`
	SecondInvalidKey     string   `json:"secondInvalidKey"`
	Fingerprints         []string `json:"fingerprints"`
	ExpectedFingerprints []string `json:"expectedFingerprints"`
	FourRows             struct {
		Thresholds []string `json:"thresholds"`
		Selected   string   `json:"selected"`
	} `json:"fourRows"`
	BackToThree struct {
		Rows     int    `json:"rows"`
		Selected string `json:"selected"`
	} `json:"backToThree"`
	PassphraseErrors []string `json:"passphraseErrors"`

	DeclineWarning struct {
		Heading                     string   `json:"heading"`
		Body                        string   `json:"body"`
		Buttons                     []string `json:"buttons"`
		PassphraseFieldsAfterSubmit []string `json:"passphraseFieldsAfterSubmit"`
	} `json:"declineWarning"`
	Result struct {
		Policy           string     `json:"policy"`
		Note             string     `json:"note"`
		Contacts         [][]string `json:"contacts"`
		ContinueDisabled bool       `json:"continueDisabled"`
		SavedLabelShown  bool       `json:"savedLabelShown"`
		FormHidden       bool       `json:"formHidden"`
	} `json:"result"`
	LeaksAfterCreate             []string                        `json:"leaksAfterCreate"`
	CancelledKeyStillDisabled    bool                            `json:"cancelledKeyStillDisabled"`
	CancelledBackupUnmarked      bool                            `json:"cancelledBackupUnmarked"`
	FailedKeyStillDisabled       bool                            `json:"failedKeyStillDisabled"`
	FailedBackupUnmarked         bool                            `json:"failedBackupUnmarked"`
	NativeSuccessfulSave         bool                            `json:"nativeSuccessfulSave"`
	OldDesktopBackupIgnored      bool                            `json:"oldDesktopBackupIgnored"`
	DesktopBackupVerified        bool                            `json:"desktopBackupVerified"`
	NativeSaveBytes              []struct{ Name, Prefix string } `json:"nativeSaveBytes"`
	VaultFile                    string                          `json:"vaultFile"`
	ContinueStillDisabled        bool                            `json:"continueStillDisabled"`
	KeyFile                      struct{ Format, Kind string }   `json:"keyFile"`
	ContinueEnabledAfterDownload bool                            `json:"continueEnabledAfterDownload"`
	Stored                       []struct {
		Name       string `json:"name"`
		HasKeyFile bool   `json:"hasKeyFile"`
		HeadSeq    int    `json:"headSeq"`
	} `json:"stored"`
	ResultSurvivesNavigation bool `json:"resultSurvivesNavigation"`
	Vault                    struct {
		Name         string     `json:"name"`
		Policy       string     `json:"policy"`
		Contacts     [][]string `json:"contacts"`
		ShareSet     string     `json:"shareSet"`
		Events       string     `json:"events"`
		NavLinkShown bool       `json:"navLinkShown"`
		NavLinkText  string     `json:"navLinkText"`
	} `json:"vault"`
	AfterLock struct {
		NavLinkShown  bool `json:"navLinkShown"`
		UnlockedBadge bool `json:"unlockedBadge"`
	} `json:"afterLock"`
	VaultURLWhileLocked string `json:"vaultUrlWhileLocked"`

	UnlockForm struct {
		Title      string `json:"title"`
		StoredHint bool   `json:"storedHint"`
	} `json:"unlockForm"`
	NoStoredSource struct {
		SourceHidden bool `json:"sourceHidden"`
		FileHidden   bool `json:"fileHidden"`
	} `json:"noStoredSource"`
	StoredSource struct {
		Value      string `json:"value"`
		Label      string `json:"label"`
		FileHidden bool   `json:"fileHidden"`
	} `json:"storedSource"`
	CompartmentSource struct {
		SourceHidden bool `json:"sourceHidden"`
		FileHidden   bool `json:"fileHidden"`
	} `json:"compartmentSource"`
	ChosenFileRequired      unlockOutcome                 `json:"chosenFileRequired"`
	ChosenFileRejected      unlockOutcome                 `json:"chosenFileRejected"`
	ChosenFileOpened        string                        `json:"chosenFileOpened"`
	CompartmentFileRequired unlockOutcome                 `json:"compartmentFileRequired"`
	MissingStoredKey        unlockOutcome                 `json:"missingStoredKey"`
	NoKeyFile               unlockOutcome                 `json:"noKeyFile"`
	WrongPassphrase         unlockOutcome                 `json:"wrongPassphrase"`
	OtherVaultsKey          unlockOutcome                 `json:"otherVaultsKey"`
	ContactKeyFile          unlockOutcome                 `json:"contactKeyFile"`
	Tampered                unlockOutcome                 `json:"tampered"`
	FailuresChangedNothing  bool                          `json:"failuresChangedNothing"`
	LeaksAfterFailures      []string                      `json:"leaksAfterFailures"`
	Unlocked                struct{ Name, Policy string } `json:"unlocked"`
	LeaksAfterUnlock        []string                      `json:"leaksAfterUnlock"`

	RememberedResult struct {
		Note             string `json:"note"`
		ContinueDisabled bool   `json:"continueDisabled"`
		SavedLabelShown  bool   `json:"savedLabelShown"`
		Policy           string `json:"policy"`
		ContactsHidden   bool   `json:"contactsHidden"`
	} `json:"rememberedResult"`
	StoredKeys                      map[string]bool                                      `json:"storedKeys"`
	WorkUnlockForm                  bool                                                 `json:"workUnlockForm"`
	WorkWrong                       string                                               `json:"workWrong"`
	WorkUnlocked                    string                                               `json:"workUnlocked"`
	OwnerOnlyPolicy                 string                                               `json:"ownerOnlyPolicy"`
	ConfiguredPolicy                string                                               `json:"configuredPolicy"`
	ConfiguredContacts              []string                                             `json:"configuredContacts"`
	InitialSetupRequiresTwo         bool                                                 `json:"initialSetupRequiresTwo"`
	InitialSetupRejectsDuplicateKey bool                                                 `json:"initialSetupRejectsDuplicateKey"`
	ConfiguredAfterReload           string                                               `json:"configuredAfterReload"`
	LeaksAtTheEnd                   []string                                             `json:"leaksAtTheEnd"`
	AutoLock                        struct{ Idle, ActiveDuring, AfterIdle, Stopped int } `json:"autoLock"`
	NoStorageResult                 struct {
		ContinueDisabled bool   `json:"continueDisabled"`
		Note             string `json:"note"`
	} `json:"noStorageResult"`
	NoStorageViolations []string `json:"noStorageViolations"`
	NoStorageExceptions []string `json:"noStorageExceptions"`

	Violations    []string     `json:"violations"`
	Exceptions    []string     `json:"exceptions"`
	ConsoleErrors []string     `json:"consoleErrors"`
	Requests      []appRequest `json:"requests"`
}

func TestCreateAndUnlockFlows(t *testing.T) {
	raw := browsertest.Run(t, buildSite(t, true), "create.mjs")
	var r createResult
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}

	// ---- the form ----
	if r.Form.Rows != 3 || !slices.Equal(r.Form.Thresholds, []string{"2 of 3", "3 of 3"}) || r.Form.Selected != "2" || r.Form.RememberChecked || r.Form.RecoveryChecked || !r.Form.RecoveryHidden ||
		!slices.Equal(r.Form.PasswordTypes, []string{"password", "password"}) {
		t.Errorf("initial form: %+v", r.Form)
	}
	if !r.DraftPreserved || r.KeyHelp.ContactLink != "#/contact" ||
		!strings.Contains(r.KeyHelp.Text, "ssh-keygen") || !strings.Contains(r.KeyHelp.Text, "fs keygen -o contact.key") {
		t.Errorf("key guidance or draft preservation: %+v preserved=%v", r.KeyHelp, r.DraftPreserved)
	}
	v := r.Validation
	if !v.StillOnForm || v.Focused != "create-name" || len(v.Errors) < 7 {
		t.Errorf("validation: %+v", v)
	}
	for _, want := range []string{"Give the vault a name.", "Give this contact a name.", "Paste this contact's public key.", "Use at least 12 characters."} {
		if !slices.Contains(v.Errors, want) {
			t.Errorf("validation lacks %q: %v", want, v.Errors)
		}
	}
	if !strings.Contains(r.DuplicateKey, "same key as another contact") {
		t.Errorf("duplicate key message = %q", r.DuplicateKey)
	}
	if !strings.Contains(r.InvalidKey, "SSH") || !strings.Contains(r.SecondInvalidKey, "SSH") {
		t.Errorf("SSH key guidance: create %q, second contact %q", r.InvalidKey, r.SecondInvalidKey)
	}
	if !slices.Equal(r.Fingerprints, r.ExpectedFingerprints) {
		t.Errorf("fingerprints shown to the user:\n got  %v\n want %v (what the contacts will read out)", r.Fingerprints, r.ExpectedFingerprints)
	}
	if !slices.Equal(r.FourRows.Thresholds, []string{"2 of 4", "3 of 4", "4 of 4"}) || r.FourRows.Selected != "2 of 4" ||
		r.BackToThree.Rows != 3 || r.BackToThree.Selected != "2 of 3" {
		t.Errorf("threshold follows the contact count: %+v %+v", r.FourRows, r.BackToThree)
	}
	if !slices.Equal(r.PassphraseErrors, []string{"Use at least 12 characters.", "The passphrases do not match."}) {
		t.Errorf("passphrase errors = %v", r.PassphraseErrors)
	}

	// ---- creating, declining to store the key file ----
	w := r.DeclineWarning
	if w.Heading != "Store the owner key file in this browser?" || !strings.Contains(w.Body, "only your passphrase stands in their way") ||
		!slices.Contains(w.Buttons, "Do not store") || !slices.Contains(w.Buttons, "Store on this device") {
		t.Errorf("warning dialog: %+v", w)
	}
	if !slices.Equal(w.PassphraseFieldsAfterSubmit, []string{"", ""}) {
		t.Errorf("the passphrase fields still held the passphrase while the vault was being created: %q", w.PassphraseFieldsAfterSubmit)
	}
	res := r.Result
	if res.Policy != "2 of 3 recovery contacts" || !strings.Contains(res.Note, "only copy of your owner key file") || !res.ContinueDisabled ||
		!res.SavedLabelShown || !res.FormHidden || len(res.Contacts) != 3 {
		t.Errorf("result: %+v", res)
	}
	for i, row := range res.Contacts {
		wantFP := strings.TrimPrefix(r.ExpectedFingerprints[i], "Fingerprint: ")
		if row[0] != string(rune('1'+i)) || row[1] != []string{"Alice", "Bob", "Carol"}[i] || row[2] != wantFP {
			t.Errorf("result contact %d = %v, want fingerprint %q", i, row, wantFP)
		}
	}
	if len(r.LeaksAfterCreate) != 0 {
		t.Errorf("secrets found on the page after creating: %v", r.LeaksAfterCreate)
	}
	if !r.CancelledKeyStillDisabled || !r.CancelledBackupUnmarked || !r.FailedKeyStillDisabled || !r.FailedBackupUnmarked || !r.NativeSuccessfulSave || !r.OldDesktopBackupIgnored || !r.DesktopBackupVerified || len(r.NativeSaveBytes) != 2 ||
		r.NativeSaveBytes[0].Name != "Personal.owner.key" || r.NativeSaveBytes[1].Name != "Personal.fsv" ||
		!strings.Contains(r.NativeSaveBytes[0].Prefix, "{") || !strings.Contains(r.NativeSaveBytes[1].Prefix, "{") {
		t.Errorf("cancelled desktop saves: key disabled %v, backup unmarked %v, calls %+v", r.CancelledKeyStillDisabled, r.CancelledBackupUnmarked, r.NativeSaveBytes)
	}
	if r.VaultFile != "foreversafe-vault" || r.KeyFile.Format != "foreversafe-keyfile" || r.KeyFile.Kind != "owner" {
		t.Errorf("downloads: vault %q, key file %+v", r.VaultFile, r.KeyFile)
	}
	if !r.ContinueStillDisabled || !r.ContinueEnabledAfterDownload {
		t.Errorf("continue button: disabled before downloading the key file %v, enabled after %v", r.ContinueStillDisabled, r.ContinueEnabledAfterDownload)
	}
	if len(r.Stored) != 1 || r.Stored[0].Name != "Personal" || r.Stored[0].HasKeyFile || r.Stored[0].HeadSeq != 1 {
		t.Errorf("stored vaults after declining: %+v", r.Stored)
	}
	if !r.ResultSurvivesNavigation {
		t.Error("leaving the result screen discarded the key file before it was saved")
	}

	// ---- the open vault and lock ----
	vt := r.Vault
	if vt.Name != "Personal" || vt.Policy != "2 of 3 recovery contacts" || vt.ShareSet != "1" || vt.Events != "2 signed events" ||
		len(vt.Contacts) != 3 || !vt.NavLinkShown || vt.NavLinkText != "Personal" {
		t.Errorf("vault view: %+v", vt)
	}
	if r.AfterLock.NavLinkShown || r.AfterLock.UnlockedBadge || r.VaultURLWhileLocked != "#/vaults" {
		t.Errorf("after lock: %+v, URL %q", r.AfterLock, r.VaultURLWhileLocked)
	}

	// ---- failing to unlock changes nothing ----
	if r.UnlockForm.Title != "Unlock “Personal”" || r.UnlockForm.StoredHint {
		t.Errorf("unlock form: %+v", r.UnlockForm)
	}
	if !r.NoStoredSource.SourceHidden || r.NoStoredSource.FileHidden {
		t.Errorf("vault without a stored key: %+v", r.NoStoredSource)
	}
	check := func(name string, o unlockOutcome, wantForm, wantField string) {
		t.Helper()
		if !o.StillOnUnlock || o.Unlocked || o.Passphrase != "" {
			t.Errorf("%s: should stay locked with the passphrase cleared: %+v", name, o)
		}
		got := ""
		if o.Form != nil {
			got = *o.Form
		}
		if wantForm != "" && !strings.Contains(got, wantForm) {
			t.Errorf("%s: message %q, want it to contain %q", name, got, wantForm)
		}
		if wantField != "" && !slices.ContainsFunc(o.Fields, func(f string) bool { return strings.Contains(f, wantField) }) {
			t.Errorf("%s: field errors %v, want one containing %q", name, o.Fields, wantField)
		}
	}
	check("no key file", r.NoKeyFile, "", "Choose your owner key file")
	check("wrong passphrase", r.WrongPassphrase, "That passphrase does not open this key file", "")
	check("another vault's key file", r.OtherVaultsKey, "does not belong to this vault", "")
	check("contact key file", r.ContactKeyFile, "contact key file", "")
	check("tampered vault", r.Tampered, "failed verification", "")
	if !r.FailuresChangedNothing || len(r.LeaksAfterFailures) != 0 {
		t.Errorf("failures changed the store: %v, secrets on the page: %v", !r.FailuresChangedNothing, r.LeaksAfterFailures)
	}
	if r.Unlocked.Name != "Personal" || r.Unlocked.Policy != "2 of 3 recovery contacts" || len(r.LeaksAfterUnlock) != 0 {
		t.Errorf("unlock with the right key file: %+v, leaks %v", r.Unlocked, r.LeaksAfterUnlock)
	}

	// ---- keeping the key file in the browser ----
	rr := r.RememberedResult
	if !strings.Contains(rr.Note, "A copy is stored in this browser") || !strings.Contains(rr.Note, "permanently") || rr.ContinueDisabled || rr.SavedLabelShown || rr.Policy != "No recovery contacts" || !rr.ContactsHidden {
		t.Errorf("remembered result: %+v", rr)
	}
	if !r.StoredKeys["Work"] || r.StoredKeys["Personal"] {
		t.Errorf("stored key files = %v", r.StoredKeys)
	}
	if !r.WorkUnlockForm || !strings.Contains(r.WorkWrong, "That passphrase does not open this key file") || r.WorkUnlocked != "Work" {
		t.Errorf("unlocking with the stored key file: hint %v, wrong passphrase %q, unlocked %q", r.WorkUnlockForm, r.WorkWrong, r.WorkUnlocked)
	}
	if r.StoredSource.Value != "stored" || !strings.Contains(r.StoredSource.Label, "stored in this browser") || !r.StoredSource.FileHidden {
		t.Errorf("stored key source: %+v", r.StoredSource)
	}
	if !r.CompartmentSource.SourceHidden || r.CompartmentSource.FileHidden {
		t.Errorf("compartment key source: %+v", r.CompartmentSource)
	}
	check("chosen file required", r.ChosenFileRequired, "", "Choose")
	check("chosen file rejected", r.ChosenFileRejected, "passphrase", "")
	if r.ChosenFileOpened != "Work" {
		t.Errorf("unlock with chosen file: %q", r.ChosenFileOpened)
	}
	check("compartment file required", r.CompartmentFileRequired, "", "private compartment")
	check("missing stored key", r.MissingStoredKey, "no longer", "")
	if r.OwnerOnlyPolicy != "No recovery contacts" || r.ConfiguredPolicy != "2 of 2 recovery contacts" || r.ConfiguredAfterReload != r.ConfiguredPolicy || !r.InitialSetupRequiresTwo || !r.InitialSetupRejectsDuplicateKey || !slices.Equal(r.ConfiguredContacts, []string{"Dave", "Erin"}) {
		t.Errorf("first recovery setup: %q, %q, %v", r.OwnerOnlyPolicy, r.ConfiguredPolicy, r.ConfiguredContacts)
	}
	if len(r.LeaksAtTheEnd) != 0 {
		t.Errorf("secrets found on the page: %v", r.LeaksAtTheEnd)
	}

	// ---- auto-lock, and no browser storage ----
	if r.AutoLock.Idle != 1 || r.AutoLock.ActiveDuring != 0 || r.AutoLock.AfterIdle != 1 || r.AutoLock.Stopped != 0 {
		t.Errorf("auto-lock: %+v", r.AutoLock)
	}
	if !r.NoStorageResult.ContinueDisabled || !strings.Contains(r.NoStorageResult.Note, "only copy of your owner key file") ||
		len(r.NoStorageViolations) != 0 || len(r.NoStorageExceptions) != 0 {
		t.Errorf("creating without browser storage: %+v %v %v", r.NoStorageResult, r.NoStorageViolations, r.NoStorageExceptions)
	}

	// ---- nothing wrong, nothing sent ----
	if len(r.Violations) != 0 || len(r.Exceptions) != 0 || len(r.ConsoleErrors) != 0 {
		t.Errorf("violations %v, exceptions %v, console errors %v", r.Violations, r.Exceptions, r.ConsoleErrors)
	}
	for _, q := range r.Requests {
		if q.Method != "GET" || q.Failed || q.HasBody || (status(q) != 200 && status(q) != 304) || !strings.HasPrefix(q.URL, "/") || strings.Contains(q.URL, "?") {
			t.Errorf("unexpected request %+v", q)
		}
	}
}
