package webtest

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/browsertest"
)

type storeResult struct {
	Raw struct {
		ListOrder      []string `json:"listOrder"`
		ListHasNoBytes bool     `json:"listHasNoBytes"`
		ListSizes      []int    `json:"listSizes"`
		ListFlags      []bool   `json:"listFlags"`
		ExactBytes     bool     `json:"exactBytes"`
		Missing        any      `json:"missing"`
		Head           struct {
			Seq  int    `json:"seq"`
			Head string `json:"head"`
		} `json:"head"`
		NoHead              any    `json:"noHead"`
		StaleWrong          string `json:"staleWrong"`
		StaleNull           string `json:"staleNull"`
		StaleNewID          string `json:"staleNewId"`
		UnchangedAfterStale bool   `json:"unchangedAfterStale"`
		NotBytes            string `json:"notBytes"`
		Update              struct {
			Name    string `json:"name"`
			Created bool   `json:"created"`
			Newer   bool   `json:"newer"`
			Size    int    `json:"size"`
			HeadSeq int    `json:"headSeq"`
		} `json:"update"`
		DefaultName    string   `json:"defaultName"`
		KeyUnknown     string   `json:"keyUnknown"`
		KeyNotBytes    string   `json:"keyNotBytes"`
		KeyListed      bool     `json:"keyListed"`
		KeyBytes       bool     `json:"keyBytes"`
		KeyOthers      bool     `json:"keyOthers"`
		Reopened       bool     `json:"reopened"`
		Pending        bool     `json:"pending"`
		PendingCount   int      `json:"pendingCount"`
		PendingIDs     []string `json:"pendingIds"`
		PendingGone    bool     `json:"pendingGone"`
		Base           bool     `json:"base"`
		Cursor         bool     `json:"cursor"`
		Conflict       bool     `json:"conflict"`
		ConflictGone   bool     `json:"conflictGone"`
		DeviceID       bool     `json:"deviceId"`
		DeviceStable   bool     `json:"deviceStable"`
		SyncResponse   string   `json:"syncResponse"`
		RetryAfter     bool     `json:"retryAfter"`
		Flusher        bool     `json:"flusher"`
		Resume         bool     `json:"resume"`
		UnsyncedExport bool     `json:"unsyncedExport"`
		UnsyncedCountA int      `json:"unsyncedCountA"`
		FullList       bool     `json:"fullList"`
		EpochChanged   bool     `json:"epochChanged"`
		FeedRequests   int      `json:"feedRequests"`
		ObjectHead     bool     `json:"objectHead"`
		ObjectTrust    bool     `json:"objectTrust"`
		ObjectRollback bool     `json:"objectRollback"`
		Deleted        struct {
			Vault any  `json:"vault"`
			Key   any  `json:"key"`
			Head  *int `json:"head"`
		} `json:"deleted"`
		Forgotten   any    `json:"forgotten"`
		Unavailable string `json:"unavailable"`
	} `json:"raw"`
	RawAfterReload []string `json:"rawAfterReload"`

	Policy struct {
		Heads map[string]int `json:"heads"`
		First struct {
			History     string `json:"history"`
			Seq         int    `json:"seq"`
			Persistence *struct {
				Supported bool   `json:"supported"`
				Granted   string `json:"granted"`
			} `json:"persistence"`
		} `json:"first"`
		Extends                string `json:"extends"`
		NoSecondPersistenceAsk bool   `json:"noSecondPersistenceAsk"`
		Same                   string `json:"same"`
		NameKept               string `json:"nameKept"`
		Rollback               struct {
			Code    string `json:"code"`
			Seen    int    `json:"seen"`
			Got     int    `json:"got"`
			Message string `json:"message"`
			Stored  bool   `json:"stored"`
			Head    int    `json:"head"`
		} `json:"rollback"`
		Fork struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Stored  bool   `json:"stored"`
		} `json:"fork"`
		Forced struct {
			History string `json:"history"`
			Head    int    `json:"head"`
			Stored  bool   `json:"stored"`
		} `json:"forced"`
		ExtendsAgain        string   `json:"extendsAgain"`
		Tampered            string   `json:"tampered"`
		Junk                string   `json:"junk"`
		UntouchedByBadSaves bool     `json:"untouchedByBadSaves"`
		Race                []string `json:"race"`
		RaceHeadIsOneOfThem bool     `json:"raceHeadIsOneOfThem"`
		RaceSame            []string `json:"raceSame"`
		Persist             struct {
			Granted     struct{ Supported, Granted bool } `json:"granted"`
			Denied      struct{ Supported, Granted bool } `json:"denied"`
			Throws      struct{ Supported, Granted bool } `json:"throws"`
			Unsupported struct{ Supported, Granted bool } `json:"unsupported"`
			Status      struct {
				Supported, Persisted bool
				Usage, Quota         int
			} `json:"status"`
			StatusEmpty struct{ Supported, Persisted bool } `json:"statusEmpty"`
			Real        struct {
				Supported bool
				Usage     string
				Quota     bool
			} `json:"real"`
		} `json:"persist"`
	} `json:"policy"`

	OptIn struct {
		Declined     bool  `json:"declined"`
		AfterDecline any   `json:"afterDecline"`
		Accepted     bool  `json:"accepted"`
		AfterAccept  []int `json:"afterAccept"`
		AskedWarning bool  `json:"askedWarning"`
		Warning      struct {
			Title, Message, ConfirmLabel, CancelLabel string
		} `json:"warning"`
	} `json:"optIn"`

	UI struct {
		Rows                  [][]string                            `json:"rows"`
		SetupIDs              map[string]string                     `json:"setupIds"`
		EmptyHidden           bool                                  `json:"emptyHidden"`
		Storage               struct{ Badge, Usage, Detail string } `json:"storage"`
		DownloadMatches       bool                                  `json:"downloadMatches"`
		ForgetDialog          struct{ Heading, Body string }        `json:"forgetDialog"`
		AfterCancelForget     string                                `json:"afterCancelForget"`
		AfterForget           string                                `json:"afterForget"`
		KeyGoneFromStore      any                                   `json:"keyGoneFromStore"`
		ForgetToast           string                                `json:"forgetToast"`
		DeleteDialog          string                                `json:"deleteDialog"`
		RowsAfterCancelDelete int                                   `json:"rowsAfterCancelDelete"`
		AfterDelete           struct {
			Vault any  `json:"vault"`
			Head  *int `json:"head"`
		} `json:"afterDelete"`
		BeforePersist string `json:"beforePersist"`
		AfterPersist  struct {
			Badge        string `json:"badge"`
			ButtonHidden bool   `json:"buttonHidden"`
		} `json:"afterPersist"`
		EmptyAgain bool `json:"emptyAgain"`
	} `json:"ui"`

	NoDB struct {
		Detail        string   `json:"detail"`
		EmptyShown    bool     `json:"emptyShown"`
		PersistHidden bool     `json:"persistHidden"`
		Toast         string   `json:"toast"`
		Violations    []string `json:"violations"`
		Exceptions    []string `json:"exceptions"`
	} `json:"noDb"`

	Violations    []string     `json:"violations"`
	Exceptions    []string     `json:"exceptions"`
	ConsoleErrors []string     `json:"consoleErrors"`
	Requests      []appRequest `json:"requests"`
}

func TestBrowserVaultStore(t *testing.T) {
	raw := browsertest.Run(t, buildSite(t, true), "store.mjs")
	var r storeResult
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}

	// ---- the raw store ----
	s := r.Raw
	if !slices.Equal(s.ListOrder, []string{"Big", "First"}) || !s.ListHasNoBytes || !slices.Equal(s.ListSizes, []int{1 << 20, 256}) ||
		slices.Contains(s.ListFlags, true) {
		t.Errorf("list: order %v, no bytes %v, sizes %v, key flags %v", s.ListOrder, s.ListHasNoBytes, s.ListSizes, s.ListFlags)
	}
	if !s.ExactBytes || s.Missing != nil || s.NoHead != nil || s.Head.Seq != 0 || s.Head.Head != "h0" {
		t.Errorf("get: exact bytes %v, missing %v, head %+v, no head %v", s.ExactBytes, s.Missing, s.Head, s.NoHead)
	}
	if s.StaleWrong != "stale_head" || s.StaleNull != "stale_head" || s.StaleNewID != "stale_head" || !s.UnchangedAfterStale || s.NotBytes != "failed" {
		t.Errorf("optimistic concurrency: %q %q %q, nothing written %v, not bytes %q", s.StaleWrong, s.StaleNull, s.StaleNewID, s.UnchangedAfterStale, s.NotBytes)
	}
	if s.Update.Name != "First" || !s.Update.Created || !s.Update.Newer || s.Update.Size != 3 || s.Update.HeadSeq != 1 {
		t.Errorf("update: %+v", s.Update)
	}
	if !strings.HasPrefix(s.DefaultName, "Vault cccccccc") {
		t.Errorf("default name = %q", s.DefaultName)
	}
	if !s.Pending || !s.PendingGone || !s.Base || !s.Cursor || !s.Conflict || !s.ConflictGone ||
		!s.DeviceID || !s.DeviceStable || s.PendingCount != 1 || !slices.Contains(s.PendingIDs, "vault-a") {
		t.Errorf("offline store state: %+v", s)
	}
	if s.SyncResponse != "rebase,refresh_policy,restore_epoch,applied" || !s.RetryAfter {
		t.Errorf("sync state: response %q retry %v", s.SyncResponse, s.RetryAfter)
	}
	if !s.Flusher {
		t.Errorf("per-item flusher did not persist, rebase, and acknowledge")
	}
	if !s.Resume {
		t.Errorf("per-item flusher did not resume the exact prepared request")
	}
	if !s.UnsyncedExport {
		t.Errorf("unsynced export did not produce a vault-scoped sealed envelope")
	}
	if s.UnsyncedCountA != 2 {
		t.Errorf("vault-a unsynced operation count = %d, want 2", s.UnsyncedCountA)
	}
	if !s.FullList || !s.EpochChanged || s.FeedRequests != 2 {
		t.Errorf("hosted sync startup: %+v", s)
	}
	if !s.ObjectHead {
		t.Errorf("per-object accepted head was not persisted: %+v", s)
	}
	if !s.ObjectTrust || !s.ObjectRollback {
		t.Errorf("per-object trusted-history checks: %+v", s)
	}
	if s.KeyUnknown != "not_found" || s.KeyNotBytes != "failed" || !s.KeyListed || !s.KeyBytes || !s.KeyOthers || !s.Reopened {
		t.Errorf("key files: %+v", s)
	}
	if s.Deleted.Vault != nil || s.Deleted.Key != nil || s.Deleted.Head == nil || *s.Deleted.Head != 1 || s.Forgotten != nil {
		t.Errorf("delete keeps the head, forgetHead removes it: %+v, forgotten %v", s.Deleted, s.Forgotten)
	}
	if s.Unavailable != "unavailable" {
		t.Errorf("no IndexedDB: %q", s.Unavailable)
	}
	if !slices.Equal(r.RawAfterReload, []string{"Big", "Vault cccccccc"}) {
		t.Errorf("data after a page reload: %v", r.RawAfterReload)
	}

	// ---- save policy ----
	p := r.Policy
	if p.Heads["v0"] != 1 || p.Heads["v1"] != 2 || p.Heads["v2"] != 3 || p.Heads["v2fork"] != 4 {
		t.Fatalf("fixture heads = %v", p.Heads)
	}
	if p.First.History != "new" || p.First.Seq != 2 || p.First.Persistence == nil || !p.First.Persistence.Supported || p.First.Persistence.Granted != "boolean" {
		t.Errorf("first save: %+v", p.First)
	}
	if p.Extends != "extends" || !p.NoSecondPersistenceAsk || p.Same != "same" || p.NameKept != "Personal" {
		t.Errorf("later saves: %q, no second ask %v, %q, name %q", p.Extends, p.NoSecondPersistenceAsk, p.Same, p.NameKept)
	}
	rb := p.Rollback
	if rb.Code != "rollback" || rb.Seen != 3 || rb.Got != 2 || !rb.Stored || rb.Head != 3 || !strings.Contains(rb.Message, "older") {
		t.Errorf("rollback: %+v", rb)
	}
	if p.Fork.Code != "fork" || !p.Fork.Stored || !strings.Contains(p.Fork.Message, "different history") {
		t.Errorf("fork: %+v", p.Fork)
	}
	if p.Forced.History != "rollback" || p.Forced.Head != 2 || !p.Forced.Stored || p.ExtendsAgain != "extends" {
		t.Errorf("forced rollback: %+v, then %q", p.Forced, p.ExtendsAgain)
	}
	if p.Tampered != "verification_failed" || p.Junk != "bad_file" || !p.UntouchedByBadSaves {
		t.Errorf("bad vaults: tampered %q, junk %q, store untouched %v", p.Tampered, p.Junk, p.UntouchedByBadSaves)
	}
	won := 0
	for _, x := range p.Race {
		if x == "saved" {
			won++
		} else if x != "fork" {
			t.Errorf("race loser = %q, want fork", x)
		}
	}
	if len(p.Race) != 2 || won != 1 || !p.RaceHeadIsOneOfThem {
		t.Errorf("competing saves: %v, head is one of them %v", p.Race, p.RaceHeadIsOneOfThem)
	}
	if !slices.Equal(p.RaceSame, []string{"fulfilled", "fulfilled"}) {
		t.Errorf("identical concurrent saves: %v", p.RaceSame)
	}
	pe := p.Persist
	if !pe.Granted.Supported || !pe.Granted.Granted || !pe.Denied.Supported || pe.Denied.Granted || !pe.Throws.Supported || pe.Throws.Granted ||
		pe.Unsupported.Supported || !pe.Status.Persisted || pe.Status.Usage != 5 || pe.Status.Quota != 10 ||
		pe.StatusEmpty.Supported || !pe.Real.Supported || pe.Real.Usage != "number" || !pe.Real.Quota {
		t.Errorf("persistence helpers: %+v", pe)
	}

	// ---- key file opt-in ----
	o := r.OptIn
	if o.Declined || o.AfterDecline != nil || !o.Accepted || !slices.Equal(o.AfterAccept, []int{5, 6, 7}) || !o.AskedWarning {
		t.Errorf("opt-in: %+v", o)
	}
	for _, phrase := range []string{"protected by your passphrase", "this browser's data", "only your passphrase", "clears its data", "download", "recovery contacts"} {
		if !strings.Contains(o.Warning.Message, phrase) {
			t.Errorf("the warning does not say %q: %s", phrase, o.Warning.Message)
		}
	}
	if o.Warning.ConfirmLabel != "Store on this device" || o.Warning.CancelLabel != "Do not store" {
		t.Errorf("warning buttons: %+v", o.Warning)
	}

	// ---- the Vaults screen ----
	u := r.UI
	if len(u.Rows) != 2 || !u.EmptyHidden {
		t.Fatalf("rows %v, empty state hidden %v", u.Rows, u.EmptyHidden)
	}
	byName := map[string][]string{}
	for _, row := range u.Rows {
		byName[row[0]] = row
	}
	if p := byName["Personal"]; p == nil || p[1] != u.SetupIDs["Personal"] || !strings.HasSuffix(p[2], "KiB") && !strings.HasSuffix(p[2], "B") ||
		!strings.HasPrefix(p[4], "event ") || p[5] != "Never backed up" || p[6] != "Stored on this device" {
		t.Errorf("Personal row = %v", byName["Personal"])
	}
	if w := byName["Work"]; w == nil || w[1] != u.SetupIDs["Work"] || w[5] != "Never backed up" || w[6] != "Not stored" {
		t.Errorf("Work row = %v", byName["Work"])
	}
	if (u.Storage.Badge != "Persistent" && u.Storage.Badge != "Best effort") || u.Storage.Detail == "" || !strings.Contains(u.Storage.Usage, "used of about") {
		t.Errorf("storage card = %+v", u.Storage)
	}
	if !u.DownloadMatches {
		t.Error("the downloaded key file differs from the stored one")
	}
	if !strings.Contains(u.ForgetDialog.Heading, "Forget the stored key file for “Personal”") || !strings.Contains(u.ForgetDialog.Body, "copy of the key file elsewhere") {
		t.Errorf("forget dialog = %+v", u.ForgetDialog)
	}
	if u.AfterCancelForget != "Stored on this device" || u.AfterForget != "Not stored" || u.KeyGoneFromStore != nil ||
		!strings.Contains(u.ForgetToast, "Key file forgotten") {
		t.Errorf("forget: after cancel %q, after confirm %q, store %v, toast %q", u.AfterCancelForget, u.AfterForget, u.KeyGoneFromStore, u.ForgetToast)
	}
	if u.DeleteDialog != "Delete “Work” from this browser?" || u.RowsAfterCancelDelete != 2 || u.AfterDelete.Vault != nil ||
		u.AfterDelete.Head == nil || *u.AfterDelete.Head < 0 {
		t.Errorf("delete: dialog %q, rows after cancel %d, after confirm %+v", u.DeleteDialog, u.RowsAfterCancelDelete, u.AfterDelete)
	}
	if u.BeforePersist != "Best effort" || u.AfterPersist.Badge != "Persistent" || !u.AfterPersist.ButtonHidden || !u.EmptyAgain {
		t.Errorf("storage card and empty state: before %q, after %+v, empty again %v", u.BeforePersist, u.AfterPersist, u.EmptyAgain)
	}

	// ---- no IndexedDB ----
	n := r.NoDB
	if !strings.Contains(n.Detail, "cannot store vaults") || !n.EmptyShown || !n.PersistHidden || !strings.Contains(n.Toast, "cannot store vaults") ||
		len(n.Violations) != 0 || len(n.Exceptions) != 0 {
		t.Errorf("without IndexedDB: %+v", n)
	}

	// ---- nothing wrong, nothing sent ----
	if len(r.Violations) != 0 || len(r.Exceptions) != 0 || len(r.ConsoleErrors) != 0 {
		t.Errorf("violations %v, exceptions %v, console errors %v", r.Violations, r.Exceptions, r.ConsoleErrors)
	}
	for _, q := range r.Requests {
		if q.Method != "GET" || q.Failed || q.HasBody || (status(q) != 200 && status(q) != 304) || !strings.HasPrefix(q.URL, "/") {
			t.Errorf("unexpected request %+v", q)
		}
	}
}
