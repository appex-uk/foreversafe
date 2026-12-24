# Configuration and deployment reference

This reference describes implemented static and hosted server configuration. It excludes the format and hosted
protocol designs. ForeverSafe is in user acceptance testing and is not an independently audited production service.

## Static web server

`foreversafe-server` serves a directory of browser assets. It stores no vault, key, plaintext or session state.
Its cryptography runs in the browser or Wasm worker.

```sh
bin/foreversafe-server -addr 127.0.0.1:8080 -root web
```

| Option | Default | Implemented behavior |
|---|---|---|
| `-addr` | `127.0.0.1:8080` | TCP listen address. It must be loopback unless `-allow-remote` is set. |
| `-root` | `web` | Directory whose files are served; it must exist and cannot be empty. |
| `-access-log` | off | Emits one structured or text access log line per request. |
| `-log-format` | `text` | Logger format: `text` or `json`. |
| `-metrics` | off | Serves bounded generic HTTP metrics at `/metrics`. |
| `-rate-limit-per-minute` | `0` | Per-IP request limit; zero disables the limit. Negative values are invalid. |
| `-allow-remote` | off | Allows a non-loopback address. It does not provide TLS. |
| `-allow-host` | none | Adds an accepted `Host` value. Repeat the option for multiple names. |

The server also has positive fixed HTTP and shutdown timeout defaults:

- read-header timeout: 5 seconds;
- read timeout: 10 seconds;
- write timeout: 60 seconds;
- idle timeout: 120 seconds;
- shutdown timeout: 5 seconds.

Loopback deployment accepts `localhost`, IPv4 loopback addresses and IPv6 loopback. A non-loopback address fails
unless `-allow-remote` is explicitly set. If `-allow-remote` is set without `-allow-host`, a remote Host header is
accepted because the process cannot know the deployment names.

Startup rejects an empty root, malformed listen address, bad host value, invalid log format, negative rate limit,
and non-positive HTTP or shutdown timeout. A missing root directory also fails to start.

The static server:

- accepts only GET and HEAD;
- confines paths with `os.Root`;
- rejects dotfile paths and directory listings;
- sets strict CSP and cross-origin isolation headers;
- disables caching of files with `Cache-Control: no-cache`;
- logs each served file and its SHA-256 at startup;
- emits `X-Trace-ID` on responses.

Every public or network-facing deployment must use HTTPS in front of the static server. `-allow-remote` only permits
binding beyond loopback; it does not add TLS. A hostile or replaceable browser origin can serve modified application
code, so pins and the server manifest are not authentication against wholesale origin compromise.

## Hosted service

`foreversafe-hosted` is the evaluation hosted API process. It requires PostgreSQL and external identity
configuration.

```sh
bin/foreversafe-hosted \
  -postgres-dsn 'host=postgres.example port=5432 dbname=foreversafe sslmode=require' \
  -auth-dir /secure/foreversafe/auth \
  -issuer https://issuer.example \
  -audience foreversafe-api \
  -jwks-url https://issuer.example/.well-known/jwks.json
```

Environment variables override the defaults listed by the process. Flags override environment variables:

| Environment variable | Flag | Default | Implemented behavior |
|---|---|---|---|
| `FOREVERSAFE_HOSTED_ADDRESS` | `-addr` | `127.0.0.1:8080` | Listen address. |
| `FOREVERSAFE_HOSTED_POSTGRES_DSN` | `-postgres-dsn` | required | PostgreSQL DSN used for migrations and object storage. |
| `FOREVERSAFE_HOSTED_AUTH_DIR` | `-auth-dir` | required | Account, session and authorization snapshot directory. |
| `FOREVERSAFE_HOSTED_ISSUER` | `-issuer` | required | Exact allowed HTTPS JWT issuer. |
| `FOREVERSAFE_HOSTED_AUDIENCE` | `-audience` | required | Allowed JWT audience. |
| `FOREVERSAFE_HOSTED_JWKS_URL` | `-jwks-url` | required | HTTPS JWKS endpoint URL. |
| `FOREVERSAFE_HOSTED_IDLE_SESSION` | `-idle-session` | `30m` | Browser-session idle lifetime; must be positive. |
| `FOREVERSAFE_HOSTED_ABSOLUTE_SESSION` | `-absolute-session` | `12h` | Browser-session absolute lifetime; must be positive. |
| `FOREVERSAFE_HOSTED_SHUTDOWN_TIMEOUT` | `-shutdown-timeout` | `10s` | Graceful shutdown timeout; must be positive. |

Startup requires a non-empty value for every required field. Issuer and JWKS values must be HTTPS URLs. The PostgreSQL
DSN must parse successfully. Invalid durations are zeroed and rejected as non-positive. Missing settings, an invalid
DSN, an unreachable database, migration failure or an invalid auth directory stops startup.

The auth directory is created with mode `0700` or narrower. It must not be a symlink or non-directory. Account,
session and authorization snapshot files are written mode `0600`. The directory may contain operator identity state,
but the process never writes vault plaintext, owner key material or passphrases.

The hosted process:

- migrates PostgreSQL at startup;
- loads account, session and authorization snapshots;
- validates JWT issuer, audience and JWKS signature;
- removes test-only account headers instead of trusting them;
- protects state-changing browser requests with a CSRF token;
- serves `/live` and `/ready`;
- returns readiness 503 when PostgreSQL or recovery/restore state prevents writes;
- shuts down gracefully on SIGINT or SIGTERM.

### Bootstrap an evaluation account

```sh
bin/foreversafe-hosted bootstrap-admin \
  -auth-dir /secure/foreversafe/auth \
  -account-id 11111111-1111-1111-1111-111111111111 \
  -issuer https://issuer.example \
  -subject immutable-subject-id \
  -vault-id 01010101010101010101010101010101
```

The `vault-id` is optional. It must be 32 lowercase or uppercase hexadecimal characters and creates an owner
authorization entry for that vault. A rerun with the same account and exact issuer/subject is safe. A rerun with a
different identity for the same account is rejected. Bootstrap creates no vault, key, plaintext or database credential.

Credential-free examples are:

- [hosted-config.example.env](hosted-config.example.env) for environment variables;
- [compose.env.example](../compose.env.example) for Compose evaluation variables.

Never commit a PostgreSQL password or DSN containing a credential.

## Container evaluation

The repository Dockerfile has separate `hosted` and `static` runtime targets. Both run as the non-root
`foreversafe` account. The Compose deployment adds a PostgreSQL 17 container and two persistent volumes:

- `pgdata`: PostgreSQL database storage;
- `hosted-auth`: account, session and authorization snapshots.

Build the targets:

```sh
podman build --target hosted -t foreversafe-hosted:local .
podman build --target static -t foreversafe-static:local .
```

Set the PostgreSQL password outside source control and start the evaluation stack:

```sh
export FOREVERSAFE_POSTGRES_PASSWORD="$(openssl rand -hex 32)"
podman compose --env-file compose.env.example up --build
```

Loopback publishes:

- static client: `127.0.0.1:8081`;
- hosted API and probes: `127.0.0.1:8080`.

PostgreSQL is not published to a host port. Compose containers use plaintext PostgreSQL on the Compose network and
plain HTTP for both host-facing ports. External TLS termination is required before any public exposure. The stack
does not add DNS, HSTS, certificates, a production reverse proxy or an approved IdP.

Stop the stack without preserving evaluation data:

```sh
podman compose down -v
```

Do not use `down -v` if the operator intends to retain data. PostgreSQL, authentication and authorization backups
have separate recovery boundaries and require restore fencing; see [Operational controls](operational-controls.md).

## Persistence and secrets

The static server has no persisted application state. Hosted persistence is split across:

- PostgreSQL for vault objects and hosted database state;
- the auth directory for accounts, sessions and authorization snapshots;
- client devices for encrypted vault files and decryption keys.

Back up PostgreSQL and the auth-directory volume as separately consistent operator assets. A database restore can
produce stale relationships or a previous restore epoch and must not silently reopen writes. Client key files,
passphrases, vault exports and recovery shares are not recoverable from the hosted database.

Use an approved secret manager or process environment for database passwords and DSNs. The Docker image contains no
embedded credential or default PostgreSQL password.

## Startup checks and failure behavior

Representative checks:

| Condition | Expected result |
|---|---|
| Static address is non-loopback without `-allow-remote` | Startup rejects with a loopback/TLS instruction. |
| Static root is missing | Startup fails to open the content root. |
| Invalid static log format or negative rate limit | Startup validation fails. |
| Hosted required setting is missing | Hosted process exits with a named required setting error. |
| Hosted issuer or JWKS URL is not HTTPS | Hosted process rejects the URL. |
| PostgreSQL DSN is invalid or unreachable | Startup exits with invalid DSN or connection failure. |
| Auth directory is missing or unsafe | Process creates a secure directory or rejects symlinks and unsafe targets. |
| PostgreSQL stops after startup | `/ready` returns HTTP 503; `/live` remains HTTP 200. |
| Bootstrap identity conflicts with an account | Bootstrap exits rather than changing the binding. |

For a repeatable smoke that exercises container startup, authentication, restart and restore behavior, run:

```sh
make hosted-smoke
```

The smoke is evaluation-only and requires Podman, `curl`, `openssl` and the PostgreSQL tools inside the Compose
environment. Public TLS, external standby/RPO/RTO, real IdP/JWKS and production signing remain separate gates.
