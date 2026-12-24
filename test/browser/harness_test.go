package webtest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/browsertest"
)

var pages = map[string]string{
	"index.html": `<!doctype html><html><head><meta charset="utf-8"><title>harness</title>
<link rel="stylesheet" href="style.css"></head><body>
<h1 id="title">Harness</h1>
<button id="inc">Increment</button><span id="count">0</span>
<input id="name"><span id="hello"></span>
<input type="file" id="file"><span id="filesize"></span>
<button id="dl">Download</button>
<fancy-box></fancy-box>
<script>window.__inline = 1</script>
<script type="module" src="app.js"></script>
</body></html>`,
	"plain.html": `<!doctype html><meta charset="utf-8"><title>plain</title><h1>second page</h1>`,
	"style.css":  `body { font-family: sans-serif }`,
	"app.js": `const $ = (id) => document.getElementById(id);
let n = 0;
$("inc").onclick = () => { $("count").textContent = ++n; };
$("name").oninput = (e) => { $("hello").textContent = e.target.value ? "hello " + e.target.value : ""; };
$("file").onchange = async (e) => { const f = e.target.files[0]; $("filesize").textContent = f.name + ":" + (await f.arrayBuffer()).byteLength; };
$("dl").onclick = () => {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([new Uint8Array([1, 2, 3, 255])]));
  a.download = "vault.fsv";
  a.click();
};
customElements.define("fancy-box", class extends HTMLElement {
  constructor() {
    super();
    const r = this.attachShadow({ mode: "open" });
    r.innerHTML = '<button id="inner">inner</button><span id="state">idle</span>';
    r.getElementById("inner").onclick = () => { r.getElementById("state").textContent = "clicked"; };
  }
});
console.log("page loaded");
console.error("boom");
setTimeout(() => { throw new Error("uncaught in page"); }, 0);
fetch("/data.json").then((r) => r.json()).then((d) => { window.__data = d; });
fetch("https://example.invalid/leak").catch(() => { window.__blocked = true; });
const w = new Worker("worker.js");
w.onmessage = (e) => { window.__worker = e.data; };`,
	"worker.js": `console.log("worker says hi");
fetch("/worker-data.json").then((r) => r.json()).then((d) => postMessage(d));`,
	"data.json":        `{"a":1}`,
	"worker-data.json": `{"w":2}`,
}

type request struct {
	Target string `json:"target"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Status *int   `json:"status"`
	Failed bool   `json:"failed"`
}

type result struct {
	BadExecutable         string `json:"badExecutable"`
	BadExecutableLeftover int    `json:"badExecutableLeftover"`
	Browser               string `json:"browser"`
	Title                 string `json:"title"`
	Count                 string `json:"count"`
	Hello                 string `json:"hello"`
	HelloAfterClear       string `json:"helloAfterClear"`
	ShadowState           string `json:"shadowState"`
	FileSize              string `json:"fileSize"`
	Download              struct {
		Filename string `json:"filename"`
		Bytes    []int  `json:"bytes"`
	} `json:"download"`
	Data             map[string]int `json:"data"`
	WorkerReply      map[string]int `json:"workerReply"`
	InlineScriptRan  bool           `json:"inlineScriptRan"`
	Violations       []string       `json:"violations"`
	Console          []string       `json:"console"`
	Exceptions       []string       `json:"exceptions"`
	Requests         []request      `json:"requests"`
	TimeoutMessage   string         `json:"timeoutMessage"`
	EvalError        string         `json:"evalError"`
	CountAfterReload string         `json:"countAfterReload"`
	SecondTitle      string         `json:"secondTitle"`
	ScreenshotBytes  int            `json:"screenshotBytes"`
	DirRemoved       bool           `json:"dirRemoved"`
	ProcessGone      bool           `json:"processGone"`
	LeftoverDirs     int            `json:"leftoverDirs"`
}

func TestHarnessAgainstTheRealServer(t *testing.T) {
	root := t.TempDir()
	for name, body := range pages {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw := browsertest.Run(t, root, "selftest.mjs")
	var r result
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	t.Logf("browser: %s", r.Browser)

	// Driving the page.
	if r.Title != "Harness" || r.Count != "3" || r.Hello != "hello World" || r.HelloAfterClear != "" ||
		r.ShadowState != "clicked" || r.FileSize != "upload.bin:1234" || r.CountAfterReload != "0" || r.SecondTitle != "second page" {
		t.Errorf("page interaction: %+v", r)
	}
	if r.Download.Filename != "vault.fsv" || !slices.Equal(r.Download.Bytes, []int{1, 2, 3, 255}) {
		t.Errorf("download = %+v", r.Download)
	}
	if r.ScreenshotBytes < 500 {
		t.Errorf("screenshot is %d bytes", r.ScreenshotBytes)
	}
	if r.Data["a"] != 1 || r.WorkerReply["w"] != 2 {
		t.Errorf("fetches: page %v, worker %v", r.Data, r.WorkerReply)
	}

	// The CSP blocks the inline script and the cross-origin fetch, and the harness reports both.
	if r.InlineScriptRan {
		t.Error("the inline script ran: the CSP is not being enforced")
	}
	hasViolation := func(substr ...string) bool {
		return slices.ContainsFunc(r.Violations, func(v string) bool {
			for _, s := range substr {
				if !strings.Contains(v, s) {
					return false
				}
			}
			return true
		})
	}
	if !hasViolation("script-src", "inline") {
		t.Errorf("no inline-script violation reported: %v", r.Violations)
	}
	if !hasViolation("connect-src", "example.invalid") {
		t.Errorf("no connect-src violation reported: %v", r.Violations)
	}

	// Console output and uncaught exceptions, from the page and from the worker.
	if !slices.Contains(r.Console, "page log page loaded") || !slices.Contains(r.Console, "page error boom") {
		t.Errorf("console = %v", r.Console)
	}
	if !slices.ContainsFunc(r.Console, func(c string) bool {
		return strings.HasPrefix(c, "worker:") && strings.HasSuffix(c, "log worker says hi")
	}) {
		t.Errorf("worker console output not captured: %v", r.Console)
	}
	if len(r.Exceptions) != 1 || !strings.Contains(r.Exceptions[0], "uncaught in page") {
		t.Errorf("exceptions = %v", r.Exceptions)
	}

	// The complete network picture: static files and the blocked request, tagged by origin target.
	find := func(target, url string) *request {
		for i := range r.Requests {
			if strings.HasPrefix(r.Requests[i].Target, target) && r.Requests[i].URL == url {
				return &r.Requests[i]
			}
		}
		return nil
	}
	for _, url := range []string{"/", "/style.css", "/app.js", "/data.json", "/worker.js"} {
		if q := find("page", url); q == nil || q.Status == nil || *q.Status != 200 || q.Method != "GET" {
			t.Errorf("page request %s = %+v", url, q)
		}
	}
	if q := find("worker:", "/worker-data.json"); q == nil || q.Status == nil || *q.Status != 200 {
		t.Errorf("worker request not captured: %+v (all: %+v)", q, r.Requests)
	}
	// A request the CSP blocks never reaches the network layer: it shows up as a violation (checked above),
	// never as a request with a response.
	if q := find("page", "https://example.invalid/leak"); q != nil && q.Status != nil {
		t.Errorf("the blocked request got a response: %+v", q)
	}

	// Error messages are useful.
	if !strings.Contains(r.TimeoutMessage, "timed out after 200 ms") || !strings.Contains(r.TimeoutMessage, "selector #does-not-exist") ||
		!strings.Contains(r.TimeoutMessage, "boom") {
		t.Errorf("timeout message = %q", r.TimeoutMessage)
	}
	if r.EvalError != "evaluate failed: Error: from the page" {
		t.Errorf("evaluate error = %q", r.EvalError)
	}

	// Always cleans up.
	if !strings.Contains(r.BadExecutable, "cannot start /nonexistent/browser") || r.BadExecutableLeftover != 0 {
		t.Errorf("bad executable: %q, %d temp dirs left", r.BadExecutable, r.BadExecutableLeftover)
	}
	if !r.DirRemoved || !r.ProcessGone || r.LeftoverDirs != 0 {
		t.Errorf("cleanup: dir removed %v, process gone %v, leftover %d", r.DirRemoved, r.ProcessGone, r.LeftoverDirs)
	}
}
