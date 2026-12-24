package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSaveFile(t *testing.T) {
	t.Parallel()
	t.Run("saves exact bytes with private permissions", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "saved.key")
		data := []byte{0, 1, 0xff}
		saved, err := saveFile("suggested.key", data, func(name string) (string, error) {
			if name != "suggested.key" {
				t.Fatalf("suggested name = %q", name)
			}
			return path, nil
		})
		if err != nil || !saved {
			t.Fatalf("save: %v, %v", saved, err)
		}
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("saved bytes = %v, error %v", got, err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("file permissions: %v, %v", info, err)
		}
	})
	t.Run("cancel does not save", func(t *testing.T) {
		t.Parallel()
		saved, err := saveFile("test.fsv", []byte("vault"), func(string) (string, error) { return "", nil })
		if err != nil || saved {
			t.Fatalf("cancel: %v, %v", saved, err)
		}
	})
	t.Run("write failure is reported", func(t *testing.T) {
		t.Parallel()
		saved, err := saveFile("test.fsv", []byte("vault"), func(string) (string, error) { return t.TempDir(), nil })
		if err == nil || saved {
			t.Fatalf("write failure: %v, %v", saved, err)
		}
	})
	t.Run("dialog failure is reported", func(t *testing.T) {
		t.Parallel()
		want := errors.New("dialog failed")
		saved, err := saveFile("test.fsv", nil, func(string) (string, error) { return "", want })
		if !errors.Is(err, want) || saved {
			t.Fatalf("dialog failure: %v, %v", saved, err)
		}
	})
}

func TestDesktopBundleContainsThePinnedApp(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"frontend/dist/index.html",
		"frontend/dist/app.js",
		"frontend/dist/worker.js",
		"frontend/dist/foreversafe.wasm",
		"frontend/dist/wasm_exec.js",
		"frontend/dist/wds/wds.js",
		"frontend/dist/wds/wds.css",
	} {
		if b, err := fs.ReadFile(assets, name); err != nil || len(b) == 0 {
			t.Errorf("missing desktop asset %s: %v", name, err)
		}
	}

	page, err := fs.ReadFile(assets, "frontend/dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`<!-- pins:begin -->`,
		`name="foreversafe-pins"`,
		`integrity="sha384-`,
	} {
		if !strings.Contains(string(page), want) {
			t.Errorf("desktop index missing %q", want)
		}
	}
}

func TestDesktopBundleServesPinnedWasmLocally(t *testing.T) {
	t.Parallel()

	dist, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		t.Fatal(err)
	}
	h := securityMiddleware(http.FileServer(http.FS(dist)))

	wasmReq := httptest.NewRequest(http.MethodGet, "/foreversafe.wasm", nil)
	wasmRec := httptest.NewRecorder()
	h.ServeHTTP(wasmRec, wasmReq)
	if wasmRec.Code != http.StatusOK {
		t.Fatalf("wasm status = %d", wasmRec.Code)
	}
	wasm := wasmRec.Body.Bytes()
	if len(wasm) < 8 || !bytes.Equal(wasm[:8], []byte("\x00asm\x01\x00\x00\x00")) {
		t.Fatal("desktop did not serve a valid Wasm module")
	}
	webWasm, err := os.ReadFile("../web/foreversafe.wasm")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := sha256.Sum256(wasm), sha256.Sum256(webWasm); got != want {
		t.Fatalf("desktop Wasm hash = %x, web Wasm hash = %x", got, want)
	}

	pageReq := httptest.NewRequest(http.MethodGet, "/", nil)
	pageRec := httptest.NewRecorder()
	h.ServeHTTP(pageRec, pageReq)
	if pageRec.Code != http.StatusOK {
		t.Fatalf("index status = %d", pageRec.Code)
	}
	if got := pageRec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "connect-src 'self'") {
		t.Fatalf("desktop index CSP = %q", got)
	}
	if strings.Contains(pageRec.Header().Get("Content-Security-Policy"), "https://") {
		t.Fatal("desktop CSP permits a network scheme")
	}
}

func TestSecurityMiddleware(t *testing.T) {
	t.Parallel()
	h := securityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	for name, want := range map[string]string{
		"X-Content-Type-Options":       "nosniff",
		"Referrer-Policy":              "no-referrer",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Embedder-Policy": "require-corp",
		"Cross-Origin-Resource-Policy": "same-origin",
		"X-Frame-Options":              "DENY",
		"Cache-Control":                "no-cache",
	} {
		if got := rec.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{
		"default-src 'none'",
		"script-src 'self' 'wasm-unsafe-eval'",
		"worker-src 'self'",
		"connect-src 'self'",
		"frame-ancestors 'none'",
		"form-action 'none'",
	} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing %q: %s", want, csp)
		}
	}
}

func TestDesktopAppExposesOnlyFileSave(t *testing.T) {
	t.Parallel()
	app := NewApp()
	r := reflect.TypeOf(app)
	if r.NumMethod() != 1 {
		t.Errorf("desktop app exposes %d methods, want only SaveFile", r.NumMethod())
	}
	if _, ok := r.MethodByName("SaveFile"); !ok {
		t.Error("desktop app does not expose SaveFile")
	}
	for _, name := range []string{
		"Greet", "Unlock", "PutItem", "GetItem", "RemoveItem", "RenameItem",
		"RotateVault", "AddContact", "Recover", "VerifyVault",
	} {
		if _, ok := r.MethodByName(name); ok {
			t.Errorf("desktop app unexpectedly exposes %s", name)
		}
	}
}
