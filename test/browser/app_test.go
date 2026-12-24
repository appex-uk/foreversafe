package webtest

import (
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/browsertest"
	"github.com/appexuk/foreversafe/internal/pin"
)

const webDir = "../../web"

// buildSite assembles what `make web` produces: the sources in web/, the vendored
// WDS, a freshly built Wasm module and the matching Go runtime shim, all pinned in index.html.
func buildSite(t *testing.T, withWasm bool) string {
	t.Helper()
	root := t.TempDir()
	copyTree(t, webDir, root)
	for _, stale := range []string{"foreversafe.wasm", "wasm_exec.js"} {
		os.Remove(filepath.Join(root, stale))
	}
	if withWasm {
		b, err := os.ReadFile(filepath.Join(builtWasm(t), "foreversafe.wasm"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "foreversafe.wasm"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	shim, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec.js"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "wasm_exec.js"), shim, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := pin.Apply(root); err != nil {
		t.Fatal(err)
	}
	return root
}

type appRequest struct {
	Target   string `json:"target"`
	Method   string `json:"method"`
	URL      string `json:"url"`
	Status   *int   `json:"status"`
	Failed   bool   `json:"failed"`
	MIMEType string `json:"mimeType"`
	HasBody  bool   `json:"hasBody"`
}

type appResult struct {
	State              string `json:"state"`
	Badge              string `json:"badge"`
	Title              string `json:"title"`
	Suite              struct{ KEM, Sig, AEAD, KDF, Format string }
	ModuleOnMainThread string `json:"moduleOnMainThread"`
	Logo               struct {
		Src, Alt    string
		Light, Dark bool
	} `json:"logo"`
	HiddenButVisible []string `json:"hiddenButVisible"`
	ControlGap       float64  `json:"controlGap"`
	SelfTest         struct{ State, Text string }
	Heartbeat        struct {
		MaxGap float64 `json:"maxGap"`
		Beats  int     `json:"beats"`
	}
	SelfTestMs            int    `json:"selfTestMs"`
	Toast                 string `json:"toast"`
	SelfTestButtonEnabled bool   `json:"selfTestButtonEnabled"`
	API                   struct {
		Methods                 []string
		UnknownMethod           string
		ConstructorIsNotAMethod string
		BadFile                 string
		MissingOption           string
		Parallel                []any
		KeyFileIsUint8Array     bool
		Transferred             struct {
			Code     string
			Detached bool
		}
		AfterClose string
	} `json:"api"`
	Routing struct {
		Initial, Status, Unknown []string
		Current, StatusCurrent   string
	} `json:"routing"`
	Theme struct{ Before, After *string } `json:"theme"`

	// failed mode
	FailureMessage    string                                 `json:"failureMessage"`
	FailedVisible     bool                                   `json:"failedVisible"`
	ReadyHidden       bool                                   `json:"readyHidden"`
	SelfTestDisabled  bool                                   `json:"selfTestDisabled"`
	HasReload         bool                                   `json:"hasReload"`
	CreateUnavailable struct{ MessageShown, FormShown bool } `json:"createUnavailable"`

	Violations    []string     `json:"violations"`
	Exceptions    []string     `json:"exceptions"`
	ConsoleErrors []string     `json:"consoleErrors"`
	Requests      []appRequest `json:"requests"`
}

func runApp(t *testing.T, root, mode string) appResult {
	t.Helper()
	raw := browsertest.Run(t, root, "app.mjs", mode)
	var r appResult
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func status(q appRequest) int {
	if q.Status == nil {
		return -1
	}
	return *q.Status
}

func TestAppRunsTheModuleInAWorker(t *testing.T) {
	r := runApp(t, buildSite(t, true), "normal")

	if r.State != "ready" || r.Badge != "Ready" || r.Title != "Vaults · ForeverSafe" {
		t.Fatalf("state %q, badge %q, title %q", r.State, r.Badge, r.Title)
	}
	if r.Suite.KEM != "ML-KEM-768" || r.Suite.Sig != "ML-DSA-65" || r.Suite.AEAD != "XChaCha20-Poly1305" ||
		r.Suite.KDF != "Argon2id" || r.Suite.Format != "version 1" {
		t.Errorf("suite = %+v", r.Suite)
	}
	if r.Logo.Src != "/foreversafe.svg" || r.Logo.Alt != "" || !r.Logo.Light || !r.Logo.Dark {
		t.Errorf("logo did not load visibly in both themes as decorative branding: %+v", r.Logo)
	}

	if len(r.HiddenButVisible) != 0 {
		t.Errorf("elements with the hidden attribute are still displayed: %v", r.HiddenButVisible)
	}
	// The module lives in the worker, not on the page.
	if r.ModuleOnMainThread != "undefined" {
		t.Errorf("window.foreversafe is %q on the main thread", r.ModuleOnMainThread)
	}
	var workerWasm *appRequest
	for i, q := range r.Requests {
		if q.Target == "worker" && q.URL == "/foreversafe.wasm" {
			workerWasm = &r.Requests[i]
		}
	}
	if workerWasm == nil || status(*workerWasm) != 200 || workerWasm.MIMEType != "application/wasm" {
		t.Errorf("the worker did not fetch foreversafe.wasm as application/wasm: %+v", workerWasm)
	}

	// Self-test passes and the page stays responsive meanwhile.
	if r.SelfTest.State != "ok" || !strings.HasPrefix(r.SelfTest.Text, "Passed in ") {
		t.Errorf("self-test = %+v", r.SelfTest)
	}
	if !strings.Contains(r.Toast, "Self-test passed") || !r.SelfTestButtonEnabled {
		t.Errorf("toast %q, button enabled %v", r.Toast, r.SelfTestButtonEnabled)
	}
	t.Logf("self-test %d ms; main-thread heartbeat: longest gap %.0f ms over %d beats (control with a 300 ms busy loop: %.0f ms)",
		r.SelfTestMs, r.Heartbeat.MaxGap, r.Heartbeat.Beats, r.ControlGap)
	if r.ControlGap < 250 {
		t.Errorf("the heartbeat did not notice a 300 ms busy loop (%.0f ms): the measurement is invalid", r.ControlGap)
	}
	if r.SelfTestMs < 300 {
		t.Errorf("the self-test took only %d ms: too short to show responsiveness", r.SelfTestMs)
	}
	if r.Heartbeat.MaxGap > 200 {
		t.Errorf("the main thread was blocked for %.0f ms during the self-test", r.Heartbeat.MaxGap)
	}
	if r.Heartbeat.Beats < r.SelfTestMs/50 {
		t.Errorf("only %d heartbeats during %d ms", r.Heartbeat.Beats, r.SelfTestMs)
	}

	// The client API.
	a := r.API
	wantMethods := []string{
		"addContact", "addPrivateRecipient", "closeShare", "configureRecovery", "createCompartment", "createVault",
		"exportAccessBundle", "exportEnrolmentRequest", "fingerprint", "generateCompartmentKey", "generateContactKey",
		"fullOwnerCompromiseRotation",
		"getItem", "getScopedItem",
		"listAuditHistory", "listContacts", "listItems", "listPrivateRecipients", "listScopedItems", "lock", "lockScoped", "moveItem",
		"openShare", "putItem", "putScopedItem", "removeItem", "removeRecovery", "removeScopedItem", "renameCompartment", "renameItem",
		"parseAccessBundle", "parseEnrolmentRequest", "requireOwnerCheckCode", "revokePrivateRecipient", "rotateVault", "recover", "recoveryRequest", "releaseShare", "unlock",
		"unlockScoped", "vaultBytes", "verifyVault", "version", "sealPending", "openPending",
	}
	slices.Sort(wantMethods)
	slices.Sort(a.Methods)
	if !slices.Equal(a.Methods, wantMethods) {
		t.Errorf("methods = %v; want %v", a.Methods, wantMethods)
	}
	if a.UnknownMethod != "unknown_method" || a.ConstructorIsNotAMethod != "unknown_method" || a.BadFile != "bad_file" ||
		a.MissingOption != "invalid_input" || a.AfterClose != "closed" {
		t.Errorf("error codes: %+v", a)
	}
	if !slices.Equal(a.Parallel, []any{"fulfilled", "rejected", "bad_file", "fulfilled", float64(1)}) {
		t.Errorf("parallel calls were mixed up: %v", a.Parallel)
	}
	if !a.KeyFileIsUint8Array || !a.Transferred.Detached || a.Transferred.Code != "invalid_input" {
		t.Errorf("binary values: %+v", a)
	}

	// Routing and theme.
	if !slices.Equal(r.Routing.Initial, []string{"vaults"}) || r.Routing.Current != "vaults" ||
		!slices.Equal(r.Routing.Status, []string{"status"}) || r.Routing.StatusCurrent != "status" ||
		!slices.Equal(r.Routing.Unknown, []string{"vaults"}) {
		t.Errorf("routing = %+v", r.Routing)
	}
	if r.Theme.After == nil || (r.Theme.Before != nil && *r.Theme.Before == *r.Theme.After) {
		t.Errorf("theme toggle did not change the theme: %+v", r.Theme)
	}

	// Nothing but static assets, and nothing wrong.
	if len(r.Violations) != 0 || len(r.Exceptions) != 0 || len(r.ConsoleErrors) != 0 {
		t.Errorf("violations %v, exceptions %v, console errors %v", r.Violations, r.Exceptions, r.ConsoleErrors)
	}
	for _, q := range r.Requests {
		if q.Method != "GET" || q.Failed || q.HasBody || (status(q) != 200 && status(q) != 304) || !strings.HasPrefix(q.URL, "/") {
			t.Errorf("unexpected request %+v", q)
		}
	}
}

func TestAppShowsAnErrorWhenTheModuleIsMissing(t *testing.T) {
	r := runApp(t, buildSite(t, false), "failed")
	checkFailedState(t, r, false)
	if !strings.Contains(r.FailureMessage, "404") {
		t.Errorf("failure message = %q, want it to mention HTTP 404", r.FailureMessage)
	}
}

func TestAppShowsAnErrorWhenTheModuleIsCorrupt(t *testing.T) {
	root := buildSite(t, true)
	if err := os.WriteFile(filepath.Join(root, "foreversafe.wasm"), []byte("this is not WebAssembly"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := runApp(t, root, "failed")
	checkFailedState(t, r, false)
	if r.FailureMessage == "" {
		t.Error("no failure message")
	}
}

func TestAppShowsAnErrorWhenTheRuntimeShimIsMissing(t *testing.T) {
	root := buildSite(t, true)
	if err := os.Remove(filepath.Join(root, "wasm_exec.js")); err != nil {
		t.Fatal(err)
	}
	r := runApp(t, root, "failed")
	checkFailedState(t, r, true) // the worker itself fails to start, which the browser reports as an exception
	if !strings.Contains(r.FailureMessage, "wasm_exec.js") {
		t.Errorf("failure message = %q, want it to name the missing file", r.FailureMessage)
	}
}

func checkFailedState(t *testing.T, r appResult, workerMayThrow bool) {
	t.Helper()
	if r.State != "failed" || r.Badge != "Failed" || !r.FailedVisible || !r.ReadyHidden || !r.SelfTestDisabled || !r.HasReload {
		t.Errorf("error state not shown: %+v", r)
	}
	if !r.CreateUnavailable.MessageShown || r.CreateUnavailable.FormShown {
		t.Errorf("without the module the Create screen should explain why and show no form: %+v", r.CreateUnavailable)
	}
	// A missing module is an error state on the page, not a blank page, an exception or a policy violation.
	if len(r.Violations) != 0 || (len(r.Exceptions) != 0 && !workerMayThrow) {
		t.Errorf("violations %v, exceptions %v", r.Violations, r.Exceptions)
	}
	for _, e := range r.Exceptions {
		if !strings.HasPrefix(e, "worker:") {
			t.Errorf("the page itself threw: %s", e)
		}
	}
}

// The page's own sources must follow the same rules as WDS: tokens only, no inline code, no HTML injection.
func TestWebSourcesFollowTheRules(t *testing.T) {
	index, err := os.ReadFile(filepath.Join(webDir, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(index)
	for _, want := range []string{
		`<link rel="stylesheet" href="/wds/wds.css" integrity="sha384-`, `<script type="module" src="/wds/wds.js" integrity="sha384-`,
		`<script type="module" src="/app.js" integrity="sha384-`, `<script src="/wds/theme-init.js" integrity="sha384-`,
		`<script src="/integrity-guard.js" integrity="sha384-`, `<meta name="foreversafe-pins"`, `<link rel="icon" href="data:,">`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html lacks %s", want)
		}
	}
	// Every script, stylesheet and preloaded module the page loads is pinned.
	for _, tag := range regexp.MustCompile(`<(?:script|link)\b[^>]*\b(?:src|href)="/[^>]*>`).FindAllString(html, -1) {
		if !strings.Contains(tag, ` integrity="sha384-`) {
			t.Errorf("unpinned resource: %s", tag)
		}
	}
	// The pinned block is generated base64 and hex; the style rules below are about what people write.
	html = regexp.MustCompile(`(?s)<!-- pins:begin -->.*<!-- pins:end -->`).ReplaceAllString(html, "")
	rules := map[string]*regexp.Regexp{
		"a <style> element":       regexp.MustCompile(`<style[\s>]`),
		"a style attribute":       regexp.MustCompile(`\sstyle\s*=`),
		"an inline event handler": regexp.MustCompile(`\son[a-z]+\s*=`),
		"a hard-coded colour":     regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(`),
		"a hard-coded length":     regexp.MustCompile(`\b[1-9][0-9.]*(?:px|rem|em|vh|vw)\b`),
		"an external resource":    regexp.MustCompile(`(?:src|href)\s*=\s*"(?:https?:)?//`),
	}
	for name, re := range rules {
		if re.MatchString(html) {
			t.Errorf("index.html contains %s: %q", name, re.FindString(html))
		}
	}
	// Every script tag must load a file; none may carry code.
	for _, tag := range regexp.MustCompile(`<script\b[^>]*>`).FindAllString(html, -1) {
		if !strings.Contains(tag, " src=") {
			t.Errorf("index.html contains an inline script: %s", tag)
		}
	}

	jsRules := map[string]*regexp.Regexp{
		"innerHTML":               regexp.MustCompile(`\.(?:inner|outer)HTML\b`),
		"insertAdjacentHTML":      regexp.MustCompile(`insertAdjacentHTML`),
		"document.write":          regexp.MustCompile(`document\.write`),
		"eval":                    regexp.MustCompile(`\beval\s*\(`),
		"new Function":            regexp.MustCompile(`new\s+Function\b`),
		"a remote URL":            regexp.MustCompile(`["'` + "`" + `]https?://`),
		"localStorage of secrets": regexp.MustCompile(`localStorage\.setItem\([^)]*(?:pass|secret|key)`),
	}
	files := 0
	err = filepath.WalkDir(webDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "wds" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".js") || d.Name() == "wasm_exec.js" {
			return nil
		}
		files++
		b, _ := os.ReadFile(p)
		for name, re := range jsRules {
			if re.Match(b) {
				t.Errorf("%s uses %s", p, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 4 {
		t.Errorf("only %d scripts scanned", files)
	}
}
