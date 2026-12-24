# Browser tests

Web features are checked in a real headless browser. `test/browser/cdp.mjs` is a small, dependency-free driver for the
Chrome DevTools Protocol (Node 22+ has a global `WebSocket`), and `internal/browsertest` runs a script against the real
`foreversafe-server`, so the page is served exactly as in production, CSP included.

```go
raw := browsertest.Run(t, siteDir, "scenario.mjs")   // node scenario.mjs BASE_URL WORKDIR
```

A script prints one `RESULT:<json>` line with what it observed (or `SKIP:<reason>`), and the Go test asserts on it.

```js
import { launch } from "./cdp.mjs";
const browser = await launch();            // null-safe: findBrowser() decides
const page = await browser.newPage();
await page.goto(baseURL + "/");
await page.type("#passphrase", "...");     // selectors pierce open shadow roots
await page.click("#create");
await page.waitFor(() => document.querySelector("#status").textContent === "done");
const download = await browser.waitForDownload({ filename: "vault.fsv" });
console.log(await page.violations(), page.requests, page.console, page.exceptions);
```

What is captured automatically, for the page and for Web Workers it starts:

| Property | Contents |
|---|---|
| `page.violations()` | CSP violations (Audits domain plus in-page `securitypolicyviolation` events) |
| `page.requests` | every network request: target, method, URL, status, MIME type, request body |
| `page.console`, `page.exceptions`, `page.logs` | console output, uncaught exceptions, browser log entries |
| `page.dialogs` | JavaScript dialogs, which are accepted automatically |

A request the CSP blocks never reaches the network layer, so it appears in `violations()`, not in `requests`: a test
that claims "only static requests were made" must assert on both.

`click` refuses to click when another element would receive the click (a toast, an overlay), and names it, so layout
regressions fail tests as they would fail a person. `data:` URLs are not network requests and are not recorded.

Helpers: `evaluate`, `waitFor`, `waitForSelector`, `click`, `type`, `press`, `setInputFiles`, `text`, `value`, `exists`,
`screenshot`, `reload`, and `browser.waitForDownload`. The browser runs with a throwaway profile that is removed even
when startup fails.

## Environment

- The browser is found in the usual places for Edge, Chrome, Chromium and a Playwright headless shell.
  `FOREVERSAFE_BROWSER=/path/to/browser` picks one; `FOREVERSAFE_BROWSER=off` behaves as if none is installed.
- Tests skip, with the reason, when Node or a browser is missing.
- Run them with `go test ./test/...`, or with everything via `make test`.
