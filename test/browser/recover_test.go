package webtest

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/browsertest"
)

type storedVault struct {
	Name       string `json:"name"`
	HasKeyFile bool   `json:"hasKeyFile"`
}

type failure struct {
	Error       string        `json:"error"`
	Store       []storedVault `json:"store"`
	ResultShown bool          `json:"resultShown"`
}

func TestRecoveryScreens(t *testing.T) {
	raw := browsertest.Run(t, buildSite(t, true), "recover.mjs")
	var r struct {
		StoreAtStart      []storedVault `json:"storeAtStart"`
		RequestValidation []string      `json:"requestValidation"`
		Request           struct {
			Policy            string `json:"policy"`
			Fingerprint       string `json:"fingerprint"`
			PassphraseCleared bool   `json:"passphraseCleared"`
		} `json:"request"`
		HelpValidation      []string `json:"helpValidation"`
		HelpWrongPassphrase struct {
			Error      string `json:"error"`
			OfferShown bool   `json:"offerShown"`
		} `json:"helpWrongPassphrase"`
		Offer struct {
			Vault             string `json:"vault"`
			Slot              string `json:"slot"`
			Policy            string `json:"policy"`
			ShareSet          string `json:"shareSet"`
			Fingerprint       string `json:"fingerprint"`
			PassphraseCleared bool   `json:"passphraseCleared"`
		} `json:"offer"`
		RefusedWrong struct {
			Error         string `json:"error"`
			ReleasedShown bool   `json:"releasedShown"`
		} `json:"refusedWrong"`
		Offer1, Offer2, Offer3 struct {
			Slot    string `json:"slot"`
			Matches bool   `json:"matches"`
		}
		HelpBadRequest struct {
			Error      string `json:"error"`
			OfferShown bool   `json:"offerShown"`
		} `json:"helpBadRequest"`
		LeftOffer struct {
			OfferShown bool `json:"offerShown"`
			TypedEmpty bool `json:"typedEmpty"`
		} `json:"leftOffer"`

		RecoverValidation  []string `json:"recoverValidation"`
		TooFew             failure  `json:"tooFew"`
		StaleShare         failure  `json:"staleShare"`
		NotAShare          failure  `json:"notAShare"`
		WrongKeyPassphrase failure  `json:"wrongKeyPassphrase"`
		Recovered          struct {
			Policy             string `json:"policy"`
			Summary            string `json:"summary"`
			ContinueDisabled   bool   `json:"continueDisabled"`
			PassphrasesCleared bool   `json:"passphrasesCleared"`
			StepsHidden        bool   `json:"stepsHidden"`
		} `json:"recovered"`
		StoredAfter []storedVault `json:"storedAfter"`
		Opened      struct {
			Name     string   `json:"name"`
			Policy   string   `json:"policy"`
			Items    []string `json:"items"`
			Contacts []string `json:"contacts"`
		} `json:"opened"`
		SecretIntact     string       `json:"secretIntact"`
		StoreKeyFile     bool         `json:"storeKeyFile"`
		Reopened         int          `json:"reopened"`
		OldKeyRejected   string       `json:"oldKeyRejected"`
		HiddenButVisible []string     `json:"hiddenButVisible"`
		Violations       []string     `json:"violations"`
		Exceptions       []string     `json:"exceptions"`
		ConsoleErrors    []string     `json:"consoleErrors"`
		Requests         []appRequest `json:"requests"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}

	if len(r.StoreAtStart) != 0 {
		t.Fatalf("the recovering device should start empty: %+v", r.StoreAtStart)
	}
	if !slices.Equal(r.RequestValidation, []string{"Choose your vault file.", "Use at least 12 characters."}) {
		t.Errorf("request validation = %v", r.RequestValidation)
	}
	if r.Request.Policy != "any 3 of 5 contacts" || len(strings.ReplaceAll(r.Request.Fingerprint, " ", "")) != 16 || !r.Request.PassphraseCleared {
		t.Errorf("request: %+v", r.Request)
	}

	// A contact sees everything, and cannot release without the typed fingerprint.
	if len(r.HelpValidation) != 4 {
		t.Errorf("help validation = %v", r.HelpValidation)
	}
	if !strings.Contains(r.HelpWrongPassphrase.Error, "passphrase") || r.HelpWrongPassphrase.OfferShown {
		t.Errorf("wrong passphrase: %+v", r.HelpWrongPassphrase)
	}
	o := r.Offer
	if o.Slot != "Contact 1 of 5" || o.Policy != "any 3 of 5 contacts" || o.ShareSet != "1" || o.Fingerprint != r.Request.Fingerprint || len(o.Vault) != 16 || !o.PassphraseCleared {
		t.Errorf("offer details: %+v", o)
	}
	if !strings.Contains(r.RefusedWrong.Error, "not the fingerprint") || r.RefusedWrong.ReleasedShown {
		t.Errorf("a wrong fingerprint must not release: %+v", r.RefusedWrong)
	}
	for i, x := range []struct {
		Slot    string `json:"slot"`
		Matches bool   `json:"matches"`
	}{r.Offer1, r.Offer2, r.Offer3} {
		if !x.Matches || !strings.HasPrefix(x.Slot, "Contact "+string(rune('1'+i))) {
			t.Errorf("offer %d: %+v", i+1, x)
		}
	}
	if !strings.Contains(r.HelpBadRequest.Error, "recovery request") || r.HelpBadRequest.OfferShown {
		t.Errorf("a share file given as the request: %+v", r.HelpBadRequest)
	}
	if r.LeftOffer.OfferShown || !r.LeftOffer.TypedEmpty {
		t.Errorf("leaving the page should drop an unreleased share: %+v", r.LeftOffer)
	}

	// Recovering: failures say why and write nothing.
	if len(r.RecoverValidation) != 6 {
		t.Errorf("recover validation = %v", r.RecoverValidation)
	}
	for name, f := range map[string]failure{"too few": r.TooFew, "stale share": r.StaleShare, "not a share": r.NotAShare, "wrong key passphrase": r.WrongKeyPassphrase} {
		if f.Error == "" || len(f.Store) != 0 || f.ResultShown {
			t.Errorf("%s: %+v", name, f)
		}
	}
	if !strings.Contains(r.TooFew.Error, "2 share files were given and 2 matched") {
		t.Errorf("too few: %q", r.TooFew.Error)
	}
	if !strings.Contains(r.StaleShare.Error, "3 share files were given and 2 matched") {
		t.Errorf("stale share: %q", r.StaleShare.Error)
	}
	if !strings.Contains(r.NotAShare.Error, "recovery request or share file") {
		t.Errorf("not a share: %q", r.NotAShare.Error)
	}
	if !strings.Contains(r.WrongKeyPassphrase.Error, "passphrase") {
		t.Errorf("wrong key passphrase: %q", r.WrongKeyPassphrase.Error)
	}

	// Success.
	rc := r.Recovered
	if rc.Policy != "3 of 5 recovery contacts" || !strings.Contains(rc.Summary, "1 item recovered from 3 usable shares") || !rc.ContinueDisabled || !rc.PassphrasesCleared || !rc.StepsHidden {
		t.Errorf("recovered: %+v", rc)
	}
	if len(r.StoredAfter) != 1 || r.StoredAfter[0].Name != "Recovered" || r.StoredAfter[0].HasKeyFile {
		t.Errorf("stored after recovery: %+v", r.StoredAfter)
	}
	if r.Opened.Name != "Recovered" || r.Opened.Policy != "3 of 5 recovery contacts" || !slices.Equal(r.Opened.Items, []string{"github"}) ||
		!slices.Equal(r.Opened.Contacts, []string{"C1", "C2", "C3", "C4", "C5"}) {
		t.Errorf("opened: %+v", r.Opened)
	}
	if r.SecretIntact != "ghp_RecoveredSecretValue_42" {
		t.Errorf("recovered secret = %q", r.SecretIntact)
	}
	if r.StoreKeyFile || r.Reopened != 1 || r.OldKeyRejected != "wrong_owner" {
		t.Errorf("new key opens: reopened %d items, key file stored %v, old key => %q", r.Reopened, r.StoreKeyFile, r.OldKeyRejected)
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
