# Local web server

`foreversafe-server` delivers the web client (HTML, JS and the Wasm module) from a directory. It is a static file
server only: it stores nothing, has no write endpoints and never sees a vault, key or secret, because all cryptography
runs in the browser. Its design follows the `lws` static server: content confined with `os.Root`, no directory
listings, no dotfiles, GET and HEAD only, timeouts and graceful shutdown, using the standard library alone.
For a complete option and persistence reference, see [Configuration and deployment](configuration.md).

```
make web       # builds web/foreversafe.wasm, copies wasm_exec.js, vendors third_party/wds into web/wds and pins everything
make run       # make web, then serves ./web on http://127.0.0.1:8080/
make run ADDR=127.0.0.1:8081  # use a different local port, e.g. to avoid a Burp proxy-listener conflict
```

The web build uses the checked-in `third_party/wds` snapshot. `wds.version` records the canonical revision and
`wds.manifest` records the snapshot file hashes. Never edit `third_party/wds` or `web/wds` directly. To intentionally
update the snapshot, change the canonical checkout and run
`make wds-update WDS_CANONICAL=/explicit/path/to/wds`; review the resulting `third_party/wds`, `wds.manifest` and
`wds.version` changes before use.

## Hosted service

`foreversafe-hosted` is the hosted API process. It requires explicit PostgreSQL and identity configuration:

```sh
bin/foreversafe-hosted \
  -postgres-dsn 'host=/tmp port=5432 user=foreversafe dbname=foreversafe sslmode=disable' \
  -auth-dir /secure/foreversafe/auth \
  -issuer https://issuer.example \
  -audience foreversafe-api \
  -jwks-url https://issuer.example/.well-known/jwks.json
```

The process migrates and opens PostgreSQL at startup, serves `/live` and `/ready`, validates JWT issuer/audience/JWKS
identity, accepts persisted browser sessions for auth HTTP routes, and shuts down on SIGINT or SIGTERM. API account
headers are test compatibility only and are ignored by the hosted process. Missing settings and database failures stop
startup explicitly. The service stores no plaintext in PostgreSQL objects and does not expose vault decryption keys.

The auth directory must be operator-managed and mode `0700` or narrower. Account/session persistence and authorization
state are outside PostgreSQL in this task. Account and session snapshot files are mode `0600`.

Service settings can be supplied by flags or environment variables. Flags override environment values:

| Environment variable | Flag |
|---|---|
| `FOREVERSAFE_HOSTED_ADDRESS` | `-addr` |
| `FOREVERSAFE_HOSTED_POSTGRES_DSN` | `-postgres-dsn` |
| `FOREVERSAFE_HOSTED_AUTH_DIR` | `-auth-dir` |
| `FOREVERSAFE_HOSTED_ISSUER` | `-issuer` |
| `FOREVERSAFE_HOSTED_AUDIENCE` | `-audience` |
| `FOREVERSAFE_HOSTED_JWKS_URL` | `-jwks-url` |
| `FOREVERSAFE_HOSTED_IDLE_SESSION` | `-idle-session` |
| `FOREVERSAFE_HOSTED_ABSOLUTE_SESSION` | `-absolute-session` |
| `FOREVERSAFE_HOSTED_SHUTDOWN_TIMEOUT` | `-shutdown-timeout` |

A credential-free example is in [hosted-config.example.env](hosted-config.example.env). PostgreSQL DSNs may contain
secrets and must be injected by the operator's secret mechanism, not committed or placed in an example.

Provision an initial IdP-bound account before exposing the service:

```sh
bin/foreversafe-hosted bootstrap-admin \
  -auth-dir /secure/foreversafe/auth \
  -account-id 11111111-1111-1111-1111-111111111111 \
  -issuer https://issuer.example \
  -subject immutable-subject-id \
  -vault-id 01010101010101010101010101010101
```

The bootstrap command creates an active account and authorization directory entry. It does not create vaults, keys,
plaintext, passwords or database credentials. Rerunning it for the same account and exact identity is safe; rerunning
it with an existing ID and a different identity fails. The operator must provision the IdP/JWKS configuration separately
and ensure that the issuer and subject are bound to the same externally verified identity.

## Container evaluation deployment

Build the hosted and static targets with the repository Dockerfile:

```sh
podman build --target hosted -t foreversafe-hosted:local .
podman build --target static -t foreversafe-static:local .
```

For a local evaluation, set a PostgreSQL password in the process environment and start [compose.yaml](../compose.yaml):

```sh
export FOREVERSAFE_POSTGRES_PASSWORD="$(openssl rand -hex 32)"
podman compose --env-file compose.env.example up --build
```

The stack publishes the hosted API on `127.0.0.1:8080` and the static personal client on `127.0.0.1:8081`.
`pgdata` retains PostgreSQL across container recreation and `hosted-auth` retains account/session snapshots.
The hosted and static images run as a non-root `foreversafe` user and use read-only container roots.

This is evaluation transport only. Compose exposes plain HTTP loopback ports and PostgreSQL uses
`sslmode=disable` inside the Compose network. TLS termination and a production certificate are external requirements;
do not expose these ports publicly without TLS. The image has no embedded credential or defaulted Compose password;
the operator must supply `FOREVERSAFE_POSTGRES_PASSWORD` and approved IdP settings.

| Flag | Default | Meaning |
|---|---|---|
| `-addr` | `127.0.0.1:8080` | Listen address. Anything but loopback is refused unless `-allow-remote` is given. |
| `-root` | `web` | Directory to serve. |
| `-access-log` | off | One log line per request. |
| `-log-format` | `text` | Access/error log format: `text` or `json`. |
| `-metrics` | off | Serve a vendor-neutral Prometheus text endpoint at `/metrics`. |
| `-allow-remote` | off | Permit a non-loopback address. Warns, because the app is then delivered over plain HTTP. |
| `-allow-host` | none | Extra `Host` header to accept (repeatable). |

## What it enforces

- **Loopback by default.** The server delivers the code that handles your secrets, so a network attacker who can
  alter that code defeats everything else (threat T-1). Serving beyond this machine needs `-allow-remote` and TLS in
  front, or use the CLI.
- **Host header check.** Only `localhost` and loopback addresses, plus any `-allow-host`, are accepted; others get
  `421`. This defeats DNS rebinding. With `-allow-remote` and no `-allow-host` the check is off, since the names are
  unknown.
- **Read-only.** Any method other than GET and HEAD gets `405` with `Allow: GET, HEAD`.
- **Confinement.** `os.Root` stops `..`, encoded traversal and symlinks from leaving the root. Directories are served
  only through an `index.html`; any path segment starting with `.` is a `404`.
- **Headers on every response, errors included:** a strict Content-Security-Policy (`default-src 'none'`, scripts,
  workers, styles, images and `connect-src` only from `'self'`, plus `'wasm-unsafe-eval'` so the Wasm module can be
  compiled; no inline script, no `eval`, no framing, no form posts), `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, cross-origin isolation headers (`COOP`, `COEP`, `CORP`), `Permissions-Policy` and
  `X-Frame-Options`.
- **`Cache-Control: no-cache` on files.** A stale app is stale security code; `Last-Modified` and range support keep
  revalidation cheap. `.wasm` is served as `application/wasm`, which streaming compilation requires.
- **A file manifest at startup.** The server logs every served file with its size and SHA-256, so the code being
  delivered can be compared with a published release.
- **Generic telemetry.** `-access-log` emits structured request logs; `-log-format=json` switches the process logger
  to JSON. Every response carries `X-Trace-ID`, and access logs include the same trace ID. `-metrics` exposes
  bounded HTTP counters and duration/in-flight gauges at `/metrics` in Prometheus text format. No MOP or third-party
  exporter is required.

The server's own packages import none of `crypto`, `vault`, `app`, `shamir` or `storage`; a test checks the full
dependency graph.

**Probes:** `GET /live` and `GET /ready` return `{"status":"UP"}` and are suitable for liveness/readiness checks.
They carry the same security headers and do not expose vault, account or file data. `HEAD` is also accepted. The
hosted service should use separate actuator endpoints for metrics and profiling behind a private network.

Not built (yet): precompressed `.br`/`.gz` files, hosted metrics and profiling, and automatic TLS.

## Page integrity

`make web` runs `cmd/foreversafe-pin`, which rewrites the block between `<!-- pins:begin -->` and `<!-- pins:end -->` in
`web/index.html`. Run it (through `make web` or `make run`) after **any** change under `web/`: a stale pin makes the
browser refuse the changed file, and `TestCommittedPinsAreCurrent` fails.

| What | How it is pinned | Checked by |
|---|---|---|
| `integrity-guard.js`, `wds/theme-init.js`, `wds/wds.css`, `wds/wds.js`, `app.js` | `integrity="sha384-..."` on the tag | the browser |
| every other module (`api.js`, the views, the WDS components) | `<link rel="modulepreload" integrity="sha384-...">`, so the module map holds the verified bytes that `import` then uses | the browser |
| `worker.js`, `wasm_exec.js` | SHA-256 in `<meta name="foreversafe-pins">` | `createClient` in `api.js`, before the Worker starts |
| `foreversafe.wasm` | SHA-256 in the same metadata | the Worker, which hashes the bytes and instantiates exactly those bytes |

If anything does not match it is not run, and the page says so: `integrity-guard.js` lists files that failed to load or
failed their hash in a banner that tells the person not to enter a passphrase, and a Wasm, worker or shim mismatch also
appears as the module's failure on the Status page (`integrity_failed`). A page without pins fails closed.

Limits, stated plainly:

- The pins are in `index.html`, delivered by the same server. They detect a mixed, stale or partly tampered bundle and
  let a release be compared with a published hash; a server that rewrites `index.html` as well defeats them. The
  server's startup manifest and published releases are the check for that (and signed releases when hosted).
- Stylesheets that other stylesheets `@import`, and the icon and token files, are not individually pinned (they carry
  no script). The browser cannot pin a Worker's script, so `worker.js` and `wasm_exec.js` are hashed by the page
  immediately before the Worker loads them, not at the instant of loading.
- Hashing needs a secure context (`localhost`, loopback or HTTPS); elsewhere the module is not run.
