package webtest

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/browsertest"
)

func TestContactScreens(t *testing.T) {
	raw := browsertest.Run(t, buildSite(t, true), "contacts.mjs")
	var r struct {
		Navigation []struct {
			Label string   `json:"label"`
			Links []string `json:"links"`
		} `json:"navigation"`
		AddDraftPreserved bool     `json:"addDraftPreserved"`
		ContactValidation []string `json:"contactValidation"`
		ContactResult     struct {
			Fingerprint       string `json:"fingerprint"`
			PublicKeyLength   int    `json:"publicKeyLength"`
			PassphraseCleared bool   `json:"passphraseCleared"`
			FormHidden        bool   `json:"formHidden"`
		} `json:"contactResult"`
		ContactKeyDownload         bool `json:"contactKeyDownload"`
		ContactKeyHoldsNoPublicKey bool `json:"contactKeyHoldsNoPublicKey"`
		ContactDiscarded           struct {
			FormShown        bool `json:"formShown"`
			ResultHidden     bool `json:"resultHidden"`
			PublicEmpty      bool `json:"publicEmpty"`
			FingerprintEmpty bool `json:"fingerprintEmpty"`
		} `json:"contactDiscarded"`

		Before struct {
			Policy       string `json:"policy"`
			Rows         int    `json:"rows"`
			NoticeHidden bool   `json:"noticeHidden"`
		} `json:"before"`
		Form struct {
			Options  [][]any `json:"options"`
			Hint     string  `json:"hint"`
			Explains bool    `json:"explains"`
		} `json:"form"`
		EmptyErrors             []string `json:"emptyErrors"`
		BadKey                  []string `json:"badKey"`
		DuplicateKey            []string `json:"duplicateKey"`
		ShownFingerprint        string   `json:"shownFingerprint"`
		Unconfirmed             []string `json:"unconfirmed"`
		HeadUnchangedByRefusals bool     `json:"headUnchangedByRefusals"`
		After                   struct {
			Policy        string     `json:"policy"`
			ShareSet      string     `json:"shareSet"`
			Rows          [][]string `json:"rows"`
			NoticeShown   bool       `json:"noticeShown"`
			Summary       string     `json:"summary"`
			Notice        string     `json:"notice"`
			UnsavedHidden bool       `json:"unsavedHidden"`
		} `json:"after"`
		Heads struct {
			H0     int  `json:"h0"`
			H1     int  `json:"h1"`
			Differ bool `json:"differ"`
		} `json:"heads"`
		DownloadIsStored bool `json:"downloadIsStored"`
		AfterReload      struct {
			Policy       string   `json:"policy"`
			Names        []string `json:"names"`
			NoticeHidden bool     `json:"noticeHidden"`
		} `json:"afterReload"`
		KeyOpensNewVault struct {
			Index     int `json:"index"`
			Threshold int `json:"threshold"`
			Total     int `json:"total"`
			ShareSet  int `json:"shareSet"`
		} `json:"keyOpensNewVault"`
		HiddenButVisible []string     `json:"hiddenButVisible"`
		Violations       []string     `json:"violations"`
		Exceptions       []string     `json:"exceptions"`
		ConsoleErrors    []string     `json:"consoleErrors"`
		Requests         []appRequest `json:"requests"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Navigation) < 2 || r.Navigation[0].Label != "Vault" ||
		!slices.Equal(r.Navigation[0].Links, []string{"Vaults", "Create vault", "Open vault", "Recover a vault"}) || r.Navigation[1].Label != "Recovery contacts" ||
		!slices.Equal(r.Navigation[1].Links, []string{"Contacts and keys", "Help someone recover"}) || !r.AddDraftPreserved {
		t.Errorf("navigation or contact draft: %+v preserved=%v", r.Navigation, r.AddDraftPreserved)
	}

	// The contact page.
	if !slices.Equal(r.ContactValidation, []string{"Use at least 12 characters.", "The passphrases do not match."}) {
		t.Errorf("contact validation = %v", r.ContactValidation)
	}
	if len(strings.ReplaceAll(r.ContactResult.Fingerprint, " ", "")) != 32 || r.ContactResult.PublicKeyLength < 1000 || !r.ContactResult.PassphraseCleared || !r.ContactResult.FormHidden {
		t.Errorf("contact result: %+v", r.ContactResult)
	}
	if !r.ContactKeyDownload || !r.ContactKeyHoldsNoPublicKey {
		t.Errorf("key file download: %v, no plaintext public key %v", r.ContactKeyDownload, r.ContactKeyHoldsNoPublicKey)
	}
	if d := r.ContactDiscarded; !d.FormShown || !d.ResultHidden || !d.PublicEmpty || !d.FingerprintEmpty {
		t.Errorf("leaving the contact page should discard the key: %+v", d)
	}

	// The owner adds that contact: the fingerprints agree.
	if r.Before.Policy != "2 of 2 recovery contacts" || r.Before.Rows != 2 || !r.Before.NoticeHidden {
		t.Errorf("before: %+v", r.Before)
	}
	if r.ShownFingerprint != r.ContactResult.Fingerprint {
		t.Errorf("owner sees fingerprint %q, contact sees %q", r.ShownFingerprint, r.ContactResult.Fingerprint)
	}
	if len(r.Form.Options) != 2 || r.Form.Options[0][0] != "2" || r.Form.Options[0][2] != true || r.Form.Options[1][1] != "3 of 3" || !r.Form.Explains ||
		!strings.Contains(r.Form.Hint, "stays at 2") {
		t.Errorf("form: %+v", r.Form)
	}
	wantEmpty := []string{"Give this contact a name.", "Paste the contact's public key.", "Confirm the fingerprint with the contact first."}
	if !slices.Equal(r.EmptyErrors, wantEmpty) {
		t.Errorf("empty errors = %v", r.EmptyErrors)
	}
	if len(r.BadKey) != 1 || !strings.Contains(r.BadKey[0], "not a valid public key") || !strings.Contains(r.BadKey[0], "SSH") {
		t.Errorf("bad key = %v", r.BadKey)
	}
	if len(r.DuplicateKey) != 1 || !strings.Contains(r.DuplicateKey[0], "same key as C0") {
		t.Errorf("duplicate key = %v", r.DuplicateKey)
	}
	if len(r.Unconfirmed) != 1 || !r.HeadUnchangedByRefusals {
		t.Errorf("unconfirmed %v, store unchanged by refusals %v", r.Unconfirmed, r.HeadUnchangedByRefusals)
	}

	a := r.After
	if a.Policy != "3 of 3 recovery contacts" || a.ShareSet != "2" || len(a.Rows) != 3 || a.Rows[2][1] != "Dana" || a.Rows[2][0] != "3" ||
		strings.ReplaceAll(a.Rows[2][2], " ", "") != strings.ReplaceAll(r.ContactResult.Fingerprint, " ", "") || !a.UnsavedHidden {
		t.Errorf("after adding: %+v", a)
	}
	if !a.NoticeShown || !strings.Contains(a.Summary, "share set 2") || !strings.Contains(a.Notice, "does not remove or revoke anyone") || !strings.Contains(a.Notice, "Send the updated vault file") {
		t.Errorf("notice: shown %v, summary %q, text %q", a.NoticeShown, a.Summary, a.Notice)
	}
	if r.Heads.H1 != r.Heads.H0+1 || !r.Heads.Differ || !r.DownloadIsStored {
		t.Errorf("one signed event and the stored file are expected: %+v, download is stored %v", r.Heads, r.DownloadIsStored)
	}
	if r.AfterReload.Policy != "3 of 3 recovery contacts" || !slices.Equal(r.AfterReload.Names, []string{"C0", "C1", "Dana"}) || !r.AfterReload.NoticeHidden {
		t.Errorf("after reload: %+v", r.AfterReload)
	}
	if k := r.KeyOpensNewVault; k.Index != 3 || k.Threshold != 3 || k.Total != 3 || k.ShareSet != 2 {
		t.Errorf("the contact's key file with the updated vault: %+v", k)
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
