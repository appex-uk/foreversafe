package webtest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/browsertest"
)

type integrityResult struct {
	State           *string  `json:"state"`
	BannerShown     bool     `json:"bannerShown"`
	Problems        []string `json:"problems"`
	Detail          string   `json:"detail"`
	GuardRan        bool     `json:"guardRan"`
	CreateFormShown bool     `json:"createFormShown"`
	Requests        []struct {
		URL    string `json:"url"`
		Status *int   `json:"status"`
		Failed bool   `json:"failed"`
	} `json:"requests"`
	Violations []string `json:"violations"`
}

func (r integrityResult) requested(path string) bool {
	for _, q := range r.Requests {
		if q.URL == path {
			return true
		}
	}
	return false
}

func tamper(t *testing.T, root, name string) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(root, name), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("\n// altered in transit\n"); err != nil {
		t.Fatal(err)
	}
}

func loadTampered(t *testing.T, change func(root string)) integrityResult {
	t.Helper()
	root := buildSite(t, true)
	if change != nil {
		change(root)
	}
	raw := browsertest.Run(t, root, "integrity.mjs")
	var r integrityResult
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestUntamperedPageRuns(t *testing.T) {
	r := loadTampered(t, nil)
	if r.State == nil || *r.State != "ready" || !r.GuardRan || r.BannerShown || len(r.Problems) != 0 || len(r.Violations) != 0 {
		t.Errorf("a pinned, untouched site should run: %+v", r)
	}
}

func TestWasmThatDoesNotMatchItsPinIsNotRun(t *testing.T) {
	r := loadTampered(t, func(root string) {
		f, err := os.OpenFile(filepath.Join(root, "foreversafe.wasm"), os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		f.Write([]byte{0})
		f.Close()
	})
	if r.State == nil || *r.State != "failed" || !r.BannerShown || r.CreateFormShown {
		t.Fatalf("state/banner: %+v", r)
	}
	if !strings.Contains(r.Detail, "foreversafe.wasm does not match the hash pinned in this page") || !strings.Contains(r.Detail, "so it was not run") {
		t.Errorf("the status page must say why: %q", r.Detail)
	}
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0], "foreversafe.wasm does not match") {
		t.Errorf("banner problems = %v", r.Problems)
	}
}

func TestWorkerFilesThatDoNotMatchTheirPinsAreNotRun(t *testing.T) {
	for _, name := range []string{"worker.js", "wasm_exec.js"} {
		t.Run(name, func(t *testing.T) {
			r := loadTampered(t, func(root string) { tamper(t, root, name) })
			if r.State == nil || *r.State != "failed" || !r.BannerShown || !strings.Contains(r.Detail, name+" does not match the hash pinned") {
				t.Errorf("%+v", r)
			}
			if r.requested("/foreversafe.wasm") {
				t.Error("the Wasm module must not even be fetched when its loader is altered")
			}
		})
	}
}

func TestPageCodeThatDoesNotMatchItsPinIsRefusedByTheBrowser(t *testing.T) {
	for _, name := range []string{"items-view.js", "app.js", "wds/wds.js", "wds/components/modal/wds-modal.js", "wds/wds.css", "integrity-guard.js"} {
		t.Run(name, func(t *testing.T) {
			r := loadTampered(t, func(root string) { tamper(t, root, name) })
			if name == "integrity-guard.js" {
				// The browser refuses the altered reporter, so it never runs; the rest is unaffected and still pinned.
				if r.GuardRan {
					t.Errorf("an altered integrity-guard.js must not run: %+v", r)
				}
				return
			}
			if !r.BannerShown || len(r.Problems) == 0 || !strings.Contains(strings.Join(r.Problems, " "), "/"+name) {
				t.Errorf("banner should name /%s: %+v", name, r)
			}
			if name == "items-view.js" || name == "app.js" {
				if r.State != nil || r.requested("/foreversafe.wasm") || r.requested("/worker.js") {
					t.Errorf("the app must not start when its code is altered: %+v", r)
				}
			}
		})
	}
}

func TestPageWithoutPinsFailsClosed(t *testing.T) {
	r := loadTampered(t, func(root string) {
		p := filepath.Join(root, "index.html")
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var kept []string
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.Contains(l, `name="foreversafe-pins"`) {
				kept = append(kept, l)
			}
		}
		os.WriteFile(p, []byte(strings.Join(kept, "\n")), 0o644)
	})
	if r.State == nil || *r.State != "failed" || !strings.Contains(r.Detail, "no pinned hash") || r.requested("/foreversafe.wasm") {
		t.Errorf("%+v", r)
	}
}
