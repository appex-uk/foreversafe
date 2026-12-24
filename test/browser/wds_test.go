package webtest

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/browsertest"
)

var update = flag.Bool("update", false, "rewrite wds.manifest from web/wds")

const (
	vendored = "../../web/wds" // the vendored copy
	manifest = "../../wds.manifest"
	canon    = "../../../wds" // the canonical Web Design System repository
)

// hashTree returns "sha256  relative/path" for every file under dir, sorted.
func hashTree(t *testing.T, dir string) []string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		lines = append(lines, fmt.Sprintf("%x  %s", sha256.Sum256(b), filepath.ToSlash(rel)))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(lines, func(a, b string) int { return strings.Compare(a[66:], b[66:]) })
	return lines
}

func TestVendoredWDSManifest(t *testing.T) {
	got := hashTree(t, vendored)
	if len(got) == 0 {
		t.Fatal("web/wds is empty: run `make wds`")
	}
	if *update {
		if err := os.WriteFile(manifest, []byte(strings.Join(got, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	wantLines := strings.Split(strings.TrimSpace(string(want)), "\n")
	if !slices.Equal(got, wantLines) {
		t.Fatalf("web/wds differs from wds.manifest. The vendored Web Design System must never be edited in place: "+
			"fix it in the canonical repo and run `make wds`.\n got  %d files\n want %d files", len(got), len(wantLines))
	}
}

func TestCleanBuildWDSInputIsPinned(t *testing.T) {
	lock, err := os.ReadFile("../../wds.version")
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(lock)), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("invalid wds.version line %q", line)
		}
		fields[key] = value
	}
	for _, key := range []string{"revision", "snapshot_sha256"} {
		if fields[key] == "" {
			t.Fatalf("wds.version missing %q", key)
		}
	}
	manifestData, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := fmt.Sprintf("%x", sha256.Sum256(manifestData))
	if fields["snapshot_sha256"] != snapshot {
		t.Fatalf("wds.version snapshot_sha256 = %s, want %s", fields["snapshot_sha256"], snapshot)
	}
	source := "../../third_party/wds"
	if got, want := hashTree(t, source), hashTree(t, vendored); !slices.Equal(got, want) {
		t.Fatal("clean-build WDS snapshot differs from the vendored web copy")
	}
}

// When the canonical repository is next to this one, the vendored files must be exactly its files.
func TestVendoredWDSMatchesCanonicalRepo(t *testing.T) {
	if _, err := os.Stat(canon); err != nil {
		t.Skip("canonical wds repository not found next to this one")
	}
	err := filepath.WalkDir(vendored, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(vendored, p)
		a, _ := os.ReadFile(p)
		b, err := os.ReadFile(filepath.Join(canon, rel))
		if err != nil {
			t.Errorf("%s is not in the canonical repo: %v", rel, err)
		} else if !bytes.Equal(a, b) {
			t.Errorf("%s differs from the canonical repo: run `make wds`", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Nothing in the vendored runtime may need 'unsafe-inline' or 'unsafe-eval'.
func TestVendoredWDSIsCSPSafe(t *testing.T) {
	forbidden := map[string]*regexp.Regexp{
		"a <style> element":           regexp.MustCompile(`<style[\s>]`),
		"a style attribute in markup": regexp.MustCompile(`\sstyle\s*=`),
		"setAttribute(\"style\")":     regexp.MustCompile(`setAttribute\(\s*["']style["']`),
		"cssText":                     regexp.MustCompile(`\.cssText\b`),
		"eval":                        regexp.MustCompile(`\beval\s*\(`),
		"new Function":                regexp.MustCompile(`new\s+Function\b`),
		"an inline event handler":     regexp.MustCompile(`\son[a-z]+\s*=\s*["']`),
		"a javascript: URL":           regexp.MustCompile(`javascript:`),
		"an external URL in CSS":      regexp.MustCompile(`url\(\s*["']?https?:`),
	}
	files := 0
	err := filepath.WalkDir(vendored, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".css")) {
			return err
		}
		files++
		b, _ := os.ReadFile(p)
		src := string(b)
		for name, re := range forbidden {
			if strings.HasSuffix(p, ".css") && name != "an external URL in CSS" {
				continue
			}
			if loc := re.FindStringIndex(src); loc != nil {
				line := 1 + strings.Count(src[:loc[0]], "\n")
				// Mentions in comments are fine.
				text := src[strings.LastIndex(src[:loc[0]], "\n")+1 : loc[1]]
				if strings.HasPrefix(strings.TrimSpace(text), "*") || strings.HasPrefix(strings.TrimSpace(text), "//") {
					continue
				}
				t.Errorf("%s:%d contains %s", p, line, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 20 {
		t.Fatalf("only %d files scanned", files)
	}
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

const wdsPage = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>WDS under CSP</title>
<link rel="icon" href="data:,">
<script src="/wds/theme-init.js"></script>
<link rel="stylesheet" href="/wds/wds.css">
<script type="module" src="/wds/wds.js"></script>
<script type="module" src="/page.js"></script></head><body>
<button id="open-modal" class="wds-btn wds-btn--primary">Open modal</button>
<button id="open-drawer" class="wds-btn wds-btn--secondary">Open drawer</button>
<button id="show-toast" class="wds-btn wds-btn--secondary">Toast</button>
<button id="ask" class="wds-btn wds-btn--danger">Delete</button>
<span id="answer"></span>
<wds-modal id="m" heading="Edit thing" size="md"><p>Modal body</p>
  <div slot="footer"><button id="m-cancel" class="wds-btn wds-btn--secondary" data-wds-close>Cancel</button></div></wds-modal>
<wds-drawer id="d" heading="Filters" side="right" size="sm"><p>Drawer body</p></wds-drawer>
</body></html>`

const pageJS = `import { toast, confirm } from "/wds/wds.js";
const $ = (id) => document.getElementById(id);
$("open-modal").onclick = () => $("m").open();
$("open-drawer").onclick = () => $("d").open();
$("show-toast").onclick = () => toast.success("Saved", { message: "Vault stored", duration: 0 });
$("ask").onclick = async () => {
  $("answer").textContent = String(await confirm({ title: "Delete item?", message: "This cannot be undone.", confirmLabel: "Delete", danger: true }));
};`

// legacyPage is a negative control: it builds a shadow-DOM <style> the way WDS did before 0.1.1.
const legacyPage = `<!doctype html><meta charset="utf-8"><title>legacy</title><script type="module" src="/legacy.js"></script><legacy-card></legacy-card>`
const legacyJS = `customElements.define("legacy-card", class extends HTMLElement {
  constructor() { super(); this.attachShadow({ mode: "open" }).innerHTML = "<style>:host{display:block;color:red}</style><p>legacy</p>"; }
});`

type wdsResult struct {
	Defined      bool `json:"defined"`
	ShadowChecks map[string]struct {
		Sheets int `json:"sheets"`
		Styles int `json:"styles"`
	} `json:"shadowChecks"`
	Modal  dialogInfo `json:"modal"`
	Drawer dialogInfo `json:"drawer"`
	Toast  struct {
		Text       string `json:"text"`
		BoxShadow  string `json:"boxShadow"`
		Display    string `json:"display"`
		Border     string `json:"border"`
		Background string `json:"background"`
	} `json:"toast"`
	ModalClosed      bool       `json:"modalClosed"`
	DrawerClosed     bool       `json:"drawerClosed"`
	ConfirmDialog    dialogInfo `json:"confirmDialog"`
	AnswerConfirm    string     `json:"answerConfirm"`
	AnswerCancel     string     `json:"answerCancel"`
	AnswerEscape     string     `json:"answerEscape"`
	ThemeAfterReload string     `json:"themeAfterReload"`
	ThemeToggled     string     `json:"themeToggled"`
	Violations       []string   `json:"violations"`
	LegacyViolations []string   `json:"legacyViolations"`
	LegacyStyled     bool       `json:"legacyStyled"`
	Exceptions       []string   `json:"exceptions"`
	ConsoleErrors    []string   `json:"consoleErrors"`
	Requests         []request  `json:"requests"`
}

type dialogInfo struct {
	Open         bool    `json:"open"`
	Display      string  `json:"display"`
	Direction    string  `json:"direction"`
	BoxShadow    string  `json:"boxShadow"`
	Radius       string  `json:"radius"`
	Width        float64 `json:"width"`
	Height       float64 `json:"height"`
	Right        float64 `json:"right"`
	Left         float64 `json:"left"`
	ViewW        float64 `json:"viewW"`
	ViewH        float64 `json:"viewH"`
	Backdrop     string  `json:"backdrop"`
	BodyPad      string  `json:"bodyPad"`
	HeaderBorder string  `json:"headerBorder"`
}

func TestWDSComponentsUnderStrictCSP(t *testing.T) {
	root := t.TempDir()
	copyTree(t, vendored, filepath.Join(root, "wds"))
	for name, body := range map[string]string{"index.html": wdsPage, "page.js": pageJS, "legacy.html": legacyPage, "legacy.js": legacyJS} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw := browsertest.Run(t, root, "wds.mjs")
	if os.Getenv("FOREVERSAFE_DEBUG") != "" {
		var pretty bytes.Buffer
		json.Indent(&pretty, raw, "", "  ")
		t.Log(pretty.String())
	}
	var r wdsResult
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}

	if !r.Defined {
		t.Fatal("the WDS elements were never defined")
	}
	for _, name := range []string{"wds-modal", "wds-drawer", "wds-toast-container"} {
		c, ok := r.ShadowChecks[name]
		if !ok || c.Sheets != 1 || c.Styles != 0 {
			t.Errorf("%s: %+v (want one adopted sheet and no <style> element)", name, c)
		}
	}

	// The styles really apply: they are not just unblocked, they work.
	m := r.Modal
	if !m.Open || m.Display != "flex" || m.Direction != "column" || m.BoxShadow == "none" || m.Radius == "0px" ||
		m.Width <= 0 || m.Width > 480 || m.BodyPad == "0px" || m.HeaderBorder == "0px" {
		t.Errorf("modal styles not applied: %+v", m)
	}
	if m.Backdrop == "" || m.Backdrop == "rgba(0, 0, 0, 0)" {
		t.Errorf("modal backdrop has no colour: %q", m.Backdrop)
	}
	if !r.ModalClosed || !r.DrawerClosed {
		t.Errorf("close: modal %v, drawer %v", r.ModalClosed, r.DrawerClosed)
	}
	d := r.Drawer
	if !d.Open || d.Display != "flex" || d.BoxShadow == "none" || d.Height < d.ViewH*0.9 || d.Right < d.ViewW-1 || d.Width >= d.ViewW {
		t.Errorf("drawer styles not applied (should be a full-height panel on the right): %+v", d)
	}
	tt := r.Toast
	if !strings.Contains(tt.Text, "Saved") || !strings.Contains(tt.Text, "Vault stored") || tt.Display != "flex" ||
		tt.BoxShadow == "none" || tt.Border == "0px" || tt.Background == "rgba(0, 0, 0, 0)" {
		t.Errorf("toast styles not applied: %+v", tt)
	}
	cd := r.ConfirmDialog
	if !cd.Open || cd.Display != "flex" || cd.BoxShadow == "none" || cd.Width > 360 {
		t.Errorf("confirm dialog styles not applied (size sm is at most 360px wide): %+v", cd)
	}
	if r.AnswerConfirm != "true" || r.AnswerCancel != "false" || r.AnswerEscape != "false" {
		t.Errorf("WDS.confirm answers: confirm=%q cancel=%q escape=%q", r.AnswerConfirm, r.AnswerCancel, r.AnswerEscape)
	}
	if r.ThemeAfterReload != "dark" || r.ThemeToggled != "light" {
		t.Errorf("theme: after reload %q, after toggle %q", r.ThemeAfterReload, r.ThemeToggled)
	}

	// Zero violations, errors or off-origin traffic across the whole run.
	if len(r.Violations) != 0 || len(r.Exceptions) != 0 || len(r.ConsoleErrors) != 0 {
		t.Errorf("violations %v, exceptions %v, console errors %v", r.Violations, r.Exceptions, r.ConsoleErrors)
	}
	for _, q := range r.Requests {
		// 304 appears after the reload: files are served with no-cache and revalidated.
		if q.Method != "GET" || q.Failed || q.Status == nil || (*q.Status != 200 && *q.Status != 304) || !strings.HasPrefix(q.URL, "/") {
			status := -1
			if q.Status != nil {
				status = *q.Status
			}
			t.Errorf("unexpected request %s %s: status %d, failed %v", q.Method, q.URL, status, q.Failed)
		}
	}
	if len(r.Requests) < 10 {
		t.Errorf("only %d requests recorded", len(r.Requests))
	}

	// Negative control: the pre-0.1.1 pattern is blocked and reported, so this test would catch a regression.
	if !slices.ContainsFunc(r.LegacyViolations, func(v string) bool { return strings.HasPrefix(v, "style-src") }) {
		t.Errorf("a shadow-DOM <style> was not reported as a CSP violation: %v", r.LegacyViolations)
	}
	if r.LegacyStyled {
		t.Error("the legacy <style> was applied despite the CSP")
	}
}
