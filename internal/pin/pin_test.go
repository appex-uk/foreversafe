package pin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, name, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func site(t *testing.T) string {
	root := t.TempDir()
	write(t, root, "index.html", "<html><head>\n  <!-- pins:begin -->\n  <!-- pins:end -->\n</head></html>\n")
	for name, content := range map[string]string{
		"integrity-guard.js": "guard", "app.js": "app", "api.js": "api", "dom.js": "dom", "worker.js": "worker",
		"wasm_exec.js": "shim", "foreversafe.wasm": "wasm", "wds/wds.js": "wds", "wds/wds.css": "css",
		"wds/theme-init.js": "theme", "wds/components/a.js": "a", ".hidden/x.js": "ignored",
	} {
		write(t, root, name, content)
	}
	return root
}

func TestApplyPinsEverythingAndCheckAgrees(t *testing.T) {
	root := site(t)
	if err := Apply(root); err != nil {
		t.Fatal(err)
	}
	if err := Check(root); err != nil {
		t.Fatalf("a freshly pinned site must check: %v", err)
	}
	page, _ := os.ReadFile(filepath.Join(root, "index.html"))
	text := string(page)
	for _, want := range []string{
		`<script src="/integrity-guard.js" integrity="sha384-`,
		`<script src="/wds/theme-init.js" integrity="sha384-`,
		`<link rel="stylesheet" href="/wds/wds.css" integrity="sha384-`,
		`<link rel="modulepreload" href="/api.js" integrity="sha384-`,
		`<link rel="modulepreload" href="/wds/components/a.js" integrity="sha384-`,
		`<script type="module" src="/wds/wds.js" integrity="sha384-`,
		`<script type="module" src="/app.js" integrity="sha384-`,
		`"foreversafe.wasm":"`, `"wasm_exec.js":"`, `"worker.js":"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	// Entry points are not also preloaded; classic scripts and dot directories are never modules.
	for _, not := range []string{`modulepreload" href="/app.js"`, `modulepreload" href="/worker.js"`, `modulepreload" href="/wds/theme-init.js"`, "hidden"} {
		if strings.Contains(text, not) {
			t.Errorf("unexpected %q", not)
		}
	}
	// Applying twice changes nothing.
	if err := Apply(root); err != nil {
		t.Fatal(err)
	}
	again, _ := os.ReadFile(filepath.Join(root, "index.html"))
	if string(again) != text {
		t.Error("Apply is not idempotent")
	}
}

func TestCheckFindsEveryKindOfDrift(t *testing.T) {
	changes := map[string]func(root string){
		"module changed":      func(root string) { write(t, root, "dom.js", "tampered") },
		"entry changed":       func(root string) { write(t, root, "app.js", "tampered") },
		"stylesheet changed":  func(root string) { write(t, root, "wds/wds.css", "tampered") },
		"worker changed":      func(root string) { write(t, root, "worker.js", "tampered") },
		"wasm changed":        func(root string) { write(t, root, "foreversafe.wasm", "tampered") },
		"module added":        func(root string) { write(t, root, "extra.js", "new") },
		"module removed":      func(root string) { os.Remove(filepath.Join(root, "dom.js")) },
		"pin metadata edited": func(root string) { replaceInPage(t, root, `"worker.js":"`, `"worker.js":"0`) },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			root := site(t)
			if err := Apply(root); err != nil {
				t.Fatal(err)
			}
			change(root)
			if err := Check(root); err == nil {
				t.Error("drift was not found")
			}
		})
	}
}

func TestCheckIgnoresBuildOutputsThatAreNotThereYet(t *testing.T) {
	root := site(t)
	if err := Apply(root); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(root, "foreversafe.wasm"))
	os.Remove(filepath.Join(root, "wasm_exec.js"))
	if err := Check(root); err != nil {
		t.Errorf("a source checkout without build outputs should still check: %v", err)
	}
}

func TestApplyNeedsMarkers(t *testing.T) {
	root := site(t)
	write(t, root, "index.html", "<html></html>")
	if err := Apply(root); err == nil || !strings.Contains(err.Error(), "markers") {
		t.Errorf("err = %v", err)
	}
}

func replaceInPage(t *testing.T, root, old, new string) {
	t.Helper()
	p := filepath.Join(root, "index.html")
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), old) {
		t.Fatalf("%q not in page", old)
	}
	os.WriteFile(p, []byte(strings.Replace(string(b), old, new, 1)), 0o644)
}

// The committed page must match the committed sources, or the browser refuses them (run `make web`).
func TestCommittedPinsAreCurrent(t *testing.T) {
	if err := Check("../../web"); err != nil {
		t.Fatal(err)
	}
}
