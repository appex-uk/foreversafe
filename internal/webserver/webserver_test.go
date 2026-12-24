package webserver

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// site builds a content root with a secret file beside it that must never be reachable.
func site(t *testing.T) (root, outside string) {
	t.Helper()
	base := t.TempDir()
	root = filepath.Join(base, "web")
	outside = filepath.Join(base, "secret.txt")
	files := map[string]string{
		"index.html":        "<!doctype html><title>foreversafe</title>",
		"app.js":            "console.log('app')",
		"worker.mjs":        "// worker",
		"style.css":         "body{}",
		"foreversafe.wasm":  "\x00asm\x01\x00\x00\x00",
		"data.json":         "{}",
		"logo.svg":          "<svg/>",
		"sub/index.html":    "sub index",
		"sub/page.txt":      "page",
		"nolist/readme.txt": "a directory without an index",
		".env":              "TOKEN=1",
		".git/config":       "[core]",
		"a/.hidden/x.txt":   "hidden dir",
	}
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(outside, []byte("TOP SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A symlink inside the root pointing outside it, and one to a directory.
	if err := os.Symlink(outside, filepath.Join(root, "escape.txt")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := os.Symlink(base, filepath.Join(root, "up")); err != nil {
		t.Fatal(err)
	}
	return root, outside
}

func newApp(t *testing.T, mutate func(*Config)) (*App, string) {
	t.Helper()
	root, _ := site(t)
	cfg := Default()
	cfg.Root = root
	if mutate != nil {
		mutate(&cfg)
	}
	app, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.root.Close() })
	return app, root
}

func do(t *testing.T, app *App, method, target string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	req.Host = "127.0.0.1:8080"
	for k, v := range hdr {
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	app.Handler().ServeHTTP(rec, req)
	return rec
}

func TestServesFilesWithCorrectTypes(t *testing.T) {
	t.Parallel()
	app, _ := newApp(t, nil)
	for target, typ := range map[string]string{
		"/":                 "text/html",
		"/index.html":       "", // redirects to "/"
		"/app.js":           "text/javascript",
		"/worker.mjs":       "text/javascript",
		"/style.css":        "text/css",
		"/foreversafe.wasm": "application/wasm",
		"/data.json":        "application/json",
		"/logo.svg":         "image/svg+xml",
		"/sub/":             "text/html",
		"/sub/page.txt":     "text/plain",
	} {
		rec := do(t, app, "GET", target, nil)
		if target == "/index.html" {
			if rec.Code != http.StatusMovedPermanently {
				t.Errorf("%s: status %d", target, rec.Code)
			}
			continue
		}
		if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), typ) {
			t.Errorf("%s: status %d, type %q, want %s", target, rec.Code, rec.Header().Get("Content-Type"), typ)
		}
	}
	rec := do(t, app, "GET", "/foreversafe.wasm", nil)
	if !bytes.HasPrefix(rec.Body.Bytes(), []byte("\x00asm")) {
		t.Error("wasm body differs")
	}
}

func TestEveryResponseCarriesTheSecurityHeaders(t *testing.T) {
	t.Parallel()
	app, _ := newApp(t, nil)
	cases := []struct {
		method, target string
		code           int
	}{
		{"GET", "/", 200}, {"GET", "/app.js", 200}, {"HEAD", "/app.js", 200},
		{"GET", "/missing", 404}, {"GET", "/.env", 404}, {"POST", "/", 405}, {"GET", "/nolist/", 404},
	}
	for _, c := range cases {
		rec := do(t, app, c.method, c.target, nil)
		if rec.Code != c.code {
			t.Errorf("%s %s: status %d, want %d", c.method, c.target, rec.Code, c.code)
		}
		h := rec.Header()
		for _, kv := range securityHeaders {
			if got := h.Get(kv[0]); got != kv[1] {
				t.Errorf("%s %s: %s = %q", c.method, c.target, kv[0], got)
			}
		}
	}
	rec := do(t, app, "GET", "/app.js", nil)
	if rec.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	if rec.Header().Get("Last-Modified") == "" {
		t.Error("no validator: no-cache needs Last-Modified or an ETag to stay cheap")
	}
}

func TestContentSecurityPolicyIsStrict(t *testing.T) {
	t.Parallel()
	directives := map[string]string{}
	for _, part := range strings.Split(ContentSecurityPolicy, ";") {
		name, value, _ := strings.Cut(strings.TrimSpace(part), " ")
		directives[name] = value
	}
	for name, want := range map[string]string{
		"default-src": "'none'", "script-src": "'self' 'wasm-unsafe-eval'", "worker-src": "'self'",
		"connect-src": "'self'", "base-uri": "'none'", "form-action": "'none'", "frame-ancestors": "'none'",
	} {
		if directives[name] != want {
			t.Errorf("%s = %q, want %q", name, directives[name], want)
		}
	}
	for name, v := range directives {
		if strings.Contains(v, "'unsafe-inline'") || strings.Contains(v, "'unsafe-eval'") || strings.Contains(v, "*") ||
			strings.Contains(v, "http:") || strings.Contains(v, "https:") {
			t.Errorf("%s allows %q", name, v)
		}
	}
}

func TestOnlyReadMethodsExist(t *testing.T) {
	t.Parallel()
	app, _ := newApp(t, nil)
	for _, target := range []string{"/", "/app.js", "/missing", "/upload", "/api/vault", "/sub/"} {
		for _, m := range []string{"POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "PROPFIND"} {
			rec := do(t, app, m, target, nil)
			if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
				t.Errorf("%s %s: status %d, Allow %q", m, target, rec.Code, rec.Header().Get("Allow"))
			}
		}
	}
	head := do(t, app, "HEAD", "/app.js", nil)
	if head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") == "" {
		t.Errorf("HEAD: %d, %d body bytes", head.Code, head.Body.Len())
	}
}

func TestContentIsConfinedToTheRoot(t *testing.T) {
	t.Parallel()
	app, _ := newApp(t, nil)
	hidden := []string{
		"/../secret.txt", "/%2e%2e/secret.txt", "/a/../../secret.txt", "/sub/../../secret.txt",
		"/..%2fsecret.txt", "/%2e%2e%2fsecret.txt", "/escape.txt", "/up/secret.txt", "/up/web/escape.txt",
		"/.env", "/.git/config", "/.git/", "/a/.hidden/x.txt", "/%2eenv", "/sub/.", "//.env",
		"/nolist/", "/nolist", "/nolist/readme.txt/", "/a/", "/missing", "/\x00",
	}
	for _, target := range hidden {
		req := httptest.NewRequest("GET", "/", nil)
		req.URL.Path = target
		req.URL.RawPath = ""
		req.Host = "127.0.0.1"
		rec := httptest.NewRecorder()
		app.Handler().ServeHTTP(rec, req)
		body := rec.Body.String()
		if strings.Contains(body, "TOP SECRET") || strings.Contains(body, "TOKEN=") || strings.Contains(body, "[core]") ||
			strings.Contains(body, "hidden dir") {
			t.Errorf("%q leaked content: %q", target, body)
		}
		if rec.Code == 200 && target != "/sub/." {
			t.Errorf("%q: status 200", target)
		}
	}
	// A directory without an index must not produce a listing.
	for _, target := range []string{"/nolist/", "/a/"} {
		rec := do(t, app, "GET", target, nil)
		if rec.Code != 404 || strings.Contains(rec.Body.String(), "readme.txt") {
			t.Errorf("%s: %d %q", target, rec.Code, rec.Body.String())
		}
	}
}

func TestRangeAndConditionalRequests(t *testing.T) {
	t.Parallel()
	app, _ := newApp(t, nil)
	rec := do(t, app, "GET", "/foreversafe.wasm", map[string]string{"Range": "bytes=0-3"})
	if rec.Code != http.StatusPartialContent || rec.Body.String() != "\x00asm" {
		t.Errorf("range: %d %q", rec.Code, rec.Body.String())
	}
	first := do(t, app, "GET", "/app.js", nil)
	rec = do(t, app, "GET", "/app.js", map[string]string{"If-Modified-Since": first.Header().Get("Last-Modified")})
	if rec.Code != http.StatusNotModified {
		t.Errorf("conditional: %d", rec.Code)
	}
}

func TestHostHeaderCheck(t *testing.T) {
	t.Parallel()
	app, _ := newApp(t, nil)
	for host, want := range map[string]int{
		"localhost": 200, "localhost:8080": 200, "LOCALHOST.:80": 200, "127.0.0.1:9": 200, "[::1]:8080": 200,
		"[::1]": 200, "127.0.0.2": 200,
		"evil.example": 421, "evil.example:8080": 421, "127.0.0.1.evil.example": 421, "": 421, "192.168.1.5": 421,
		"localhost.evil.example": 421,
	} {
		if rec := do(t, app, "GET", "/", map[string]string{"Host": host}); rec.Code != want {
			t.Errorf("Host %q: status %d, want %d", host, rec.Code, want)
		}
	}

	allowed, _ := newApp(t, func(c *Config) { c.AllowedHosts = []string{"ForeverSafe.Example"} })
	if rec := do(t, allowed, "GET", "/", map[string]string{"Host": "foreversafe.example:443"}); rec.Code != 200 {
		t.Errorf("allowed host: %d", rec.Code)
	}
	if rec := do(t, allowed, "GET", "/", map[string]string{"Host": "other.example"}); rec.Code != 421 {
		t.Errorf("unlisted host: %d", rec.Code)
	}

	// A remote deployment that listed no hosts cannot know its own name.
	remote, _ := newApp(t, func(c *Config) { c.AllowRemote = true; c.Address = "0.0.0.0:8080" })
	if rec := do(t, remote, "GET", "/", map[string]string{"Host": "anything.example"}); rec.Code != 200 {
		t.Errorf("remote without hosts: %d", rec.Code)
	}
}

func TestConfigValidation(t *testing.T) {
	t.Parallel()
	ok := func(mutate func(*Config)) error {
		c := Default()
		c.Root = "web"
		mutate(&c)
		return c.Validate()
	}
	for _, addr := range []string{"127.0.0.1:8080", "127.0.0.1:0", "localhost:8080", "[::1]:8080", "127.5.5.5:1"} {
		if err := ok(func(c *Config) { c.Address = addr }); err != nil {
			t.Errorf("%s rejected: %v", addr, err)
		}
	}
	for _, addr := range []string{":8080", "0.0.0.0:8080", "[::]:8080", "192.168.1.5:80", "example.com:80", "10.0.0.1:1"} {
		if err := ok(func(c *Config) { c.Address = addr }); err == nil || !strings.Contains(err.Error(), "-allow-remote") {
			t.Errorf("%s accepted or wrong message: %v", addr, err)
		}
		if err := ok(func(c *Config) { c.Address = addr; c.AllowRemote = true }); err != nil {
			t.Errorf("%s with AllowRemote: %v", addr, err)
		}
	}
	for name, mutate := range map[string]func(*Config){
		"no port":        func(c *Config) { c.Address = "127.0.0.1" },
		"empty address":  func(c *Config) { c.Address = "" },
		"empty root":     func(c *Config) { c.Root = "" },
		"bad host":       func(c *Config) { c.AllowedHosts = []string{"a b"} },
		"empty host":     func(c *Config) { c.AllowedHosts = []string{""} },
		"zero timeout":   func(c *Config) { c.ReadTimeout = 0 },
		"negative drain": func(c *Config) { c.ShutdownTimeout = -1 },
	} {
		if err := ok(mutate); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := New(Config{}, nil); err == nil {
		t.Error("empty config accepted")
	}
	cfg := Default()
	cfg.Root = filepath.Join(t.TempDir(), "missing")
	if _, err := New(cfg, nil); err == nil {
		t.Error("missing root accepted")
	}
}

func TestManifestHashesOnlyServedFiles(t *testing.T) {
	t.Parallel()
	app, root := newApp(t, nil)
	m, err := app.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range m {
		paths = append(paths, f.Path)
		body, err := os.ReadFile(filepath.Join(root, strings.TrimPrefix(f.Path, "/")))
		if err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf("%x", sha256.Sum256(body)); f.SHA256 != want || f.Size != int64(len(body)) {
			t.Errorf("%s: %+v", f.Path, f)
		}
	}
	want := []string{"/app.js", "/data.json", "/foreversafe.wasm", "/index.html", "/logo.svg", "/nolist/readme.txt",
		"/style.css", "/sub/index.html", "/sub/page.txt", "/worker.mjs"}
	if strings.Join(paths, " ") != strings.Join(want, " ") {
		t.Fatalf("manifest = %v\nwant     %v (no dotfiles, no symlinks out of the root, sorted)", paths, want)
	}
}

func TestRateLimitPerMinute(t *testing.T) {
	t.Parallel()
	app, _ := newApp(t, func(cfg *Config) { cfg.RateLimitPerMinute = 2 })
	for i := 0; i < 2; i++ {
		if rec := do(t, app, "GET", "/app.js", nil); rec.Code != http.StatusOK {
			t.Fatalf("allowed request %d: %d", i, rec.Code)
		}
	}
	rec := do(t, app, "GET", "/app.js", nil)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "60" {
		t.Fatalf("rate limit: %d, retry=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
}

func TestReadyEndpointUsesRecoveryReadiness(t *testing.T) {
	t.Parallel()
	app, _ := newApp(t, func(cfg *Config) {
		cfg.Ready = func() (bool, string) {
			return false, "restoring database and replaying audit"
		}
	})
	rec := do(t, app, "GET", "/live", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/live status = %d", rec.Code)
	}
	rec = do(t, app, "GET", "/ready", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/ready status = %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"status":"DOWN"`) ||
		!strings.Contains(rec.Body.String(), "restoring database") {
		t.Fatalf("/ready body = %q", rec.Body.String())
	}
}

func TestHealthEndpoints(t *testing.T) {
	t.Parallel()
	app, _ := newApp(t, nil)
	for _, target := range []string{"/live", "/ready"} {
		rec := do(t, app, "GET", target, nil)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status %d", target, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `"status":"UP"`) {
			t.Errorf("%s: body %q", target, rec.Body.String())
		}
	}
}

func TestGenericTelemetryJSONTraceAndMetrics(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	root, _ := site(t)
	cfg := Default()
	cfg.Root = root
	cfg.AccessLog = true
	cfg.Metrics = true
	app, err := New(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	defer app.root.Close()

	rec := do(t, app, "GET", "/app.js", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("app status = %d", rec.Code)
	}
	traceID := rec.Header().Get("X-Trace-ID")
	if len(traceID) != 32 {
		t.Fatalf("trace id = %q", traceID)
	}
	out := buf.String()
	if !strings.Contains(out, `"msg":"request"`) || !strings.Contains(out, `"traceId":"`+traceID+`"`) {
		t.Fatalf("json access log:\n%s", out)
	}

	metrics := do(t, app, "GET", "/metrics", nil)
	if metrics.Code != http.StatusOK ||
		!strings.Contains(metrics.Body.String(), "foreversafe_http_requests_total") ||
		!strings.Contains(metrics.Body.String(), "foreversafe_http_request_duration_seconds") {
		t.Fatalf("metrics = %d %q", metrics.Code, metrics.Body.String())
	}
}

func TestAccessLog(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	root, _ := site(t)
	cfg := Default()
	cfg.Root, cfg.AccessLog = root, true
	app, err := New(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	defer app.root.Close()
	do(t, app, "GET", "/app.js", nil)
	do(t, app, "GET", "/missing", nil)
	out := buf.String()
	if strings.Count(out, "msg=request") != 2 || !strings.Contains(out, "path=/app.js") || !strings.Contains(out, "status=200") ||
		!strings.Contains(out, "status=404") || !strings.Contains(out, "bytes=18") {
		t.Fatalf("access log:\n%s", out)
	}
	quiet, _ := newApp(t, nil)
	if rec := do(t, quiet, "GET", "/app.js", nil); rec.Code != 200 {
		t.Fatal("quiet app broken")
	}
}

func TestServeAndStopOverRealSockets(t *testing.T) {
	t.Parallel()
	app, _ := newApp(t, func(c *Config) { c.Address = "127.0.0.1:0"; c.ShutdownTimeout = 2 * time.Second })
	ln, err := app.Listen()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- app.Serve(ln) }()

	base := "http://" + ln.Addr().String()
	resp, err := http.Get(base + "/foreversafe.wasm")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/wasm" || len(body) != 8 {
		t.Fatalf("over a socket: %d %q %d bytes", resp.StatusCode, resp.Header.Get("Content-Type"), len(body))
	}
	// A real request with a foreign Host header is refused.
	req, _ := http.NewRequest("GET", base+"/", nil)
	req.Host = "evil.example"
	if resp, err = http.DefaultClient.Do(req); err != nil || resp.StatusCode != 421 {
		t.Fatalf("rebinding request: %v %v", resp, err)
	}
	resp.Body.Close()

	if err := app.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Serve after Stop: %v", err)
	}
	if _, err := http.Get(base + "/"); err == nil {
		t.Fatal("still listening after Stop")
	}
}

// The server holds no vault data and no keys, so it must not be able to use any
// of the code that does (docs/phases/phase-1-mvp.md, TASK-011).
func TestServerImportsNoVaultCode(t *testing.T) {
	t.Parallel()
	out, err := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", ".", "../../cmd/foreversafe-server").Output()
	if err != nil {
		t.Skip("go list unavailable:", err)
	}
	forbidden := []string{"/internal/crypto", "/internal/vault", "/internal/app", "/internal/shamir", "/internal/storage",
		"/internal/strictjson", "golang.org/x/crypto"}
	for _, dep := range strings.Fields(string(out)) {
		if strings.HasPrefix(dep, "vendor/") { // the standard library's own copies, used by net/http
			continue
		}
		for _, bad := range forbidden {
			if strings.Contains(dep, bad) {
				t.Errorf("the web server depends on %s", dep)
			}
		}
	}
}
