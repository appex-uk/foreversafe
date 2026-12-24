# Operations and recovery

This runbook is for the static and hosted evaluation deployment. It does not promise production RPO/RTO, external
standby recovery or hosted key recovery. ForeverSafe is in user acceptance testing and has not been independently
audited.

## Separate the recovery boundaries

There are three separate recovery domains:

| Domain | Operator or owner action | What cannot be recovered |
|---|---|---|
| Static client delivery | Replace a pinned web bundle and rollback the deployment | Vault plaintext or files never handled by the static server |
| Hosted database | Back up PostgreSQL and application state, then restore consistently and fence writes | Lost device key files or passphrases |
| Client vault | Restore `.fsv` and the matching owner/key files, or use configured recovery contacts | Owner key, passphrase or sufficient recovery shares when all are lost |

The hosted database stores opaque objects and metadata. It does not store plaintext, owner passphrases or private key
files. A database restore is not a vault-key recovery mechanism.

## Health and monitoring

Static `foreversafe-server`:

- no `/live` or `/ready` API is implemented; inspect process liveness and HTTP GET/HEAD behavior;
- use `-access-log` and `-log-format=json` for request logs;
- use `-metrics` to expose `/metrics` without a third-party exporter;
- logs include `X-Trace-ID` values; do not log request bodies or secrets.

Hosted `foreversafe-hosted`:

- `GET /live` is process liveness;
- `GET /ready` fails with HTTP 503 when storage or recovery state prevents writes;
- PostgreSQL, authentication and authorization state all affect startup/readiness;
- response trace IDs and stable problem codes provide correlation.

For the evaluation Compose stack:

```sh
curl -fsS http://127.0.0.1:8080/live
curl -fsS http://127.0.0.1:8080/ready
curl -fsS http://127.0.0.1:8081/
```

Do not expose these loopback HTTP ports publicly. External production monitoring and alert delivery are operator
integration work, not a built-in SaaS service.

Alert on rising 401/403/423/503 rates, database or audit-stream write failures, restore epoch changes, repeated
authentication or relationship failures, and delayed owner-replacement notifications.

## Static deployment

Build from the pinned source:

```sh
make web
make build
make verify-release
```

Run loopback-only:

```sh
bin/foreversafe-server -addr 127.0.0.1:8080 -root web
```

Before a network deployment:

1. Use `-allow-remote` only with TLS in front.
2. Add required host names with `-allow-host`.
3. Confirm CSP, COOP, COEP, CORP and asset pins.
4. Compare the startup manifest with approved release artifacts.
5. Use atomic publishing so one deploy cannot expose a mixed bundle.
6. Retain the previous bundle for rollback.

A static rollback is a rollback of browser assets, not vault data. Do not roll forward or backward without checking
format compatibility because older clients can reject newer vault layouts.

## Hosted deployment

Build and configure the hosted target:

```sh
podman build --target hosted -t foreversafe-hosted:local .
podman build --target static -t foreversafe-static:local .
export FOREVERSAFE_POSTGRES_PASSWORD="$(openssl rand -hex 32)"
podman compose --env-file compose.env.example up --build
```

Deployment prerequisites:

- a reachable PostgreSQL 17-compatible evaluation database;
- a secure, mode `0700` auth volume;
- HTTPS issuer and JWKS endpoints;
- an injected PostgreSQL DSN containing no source-controlled credential;
- external TLS for any public browser origin.

The containers use read-only roots and drop Linux capabilities. PostgreSQL data remains in `pgdata`; account,
session and authorization data remain in `hosted-auth`.

Before restart or upgrade:

1. Verify the previous image and configuration are recorded.
2. Back up PostgreSQL and the auth volume.
3. Confirm that migrations are compatible and reversible or that rollback is possible.
4. Fence writes if object or audit consistency is uncertain.
5. Restart hosted containers and wait for `/ready` before accepting traffic.
6. Run a focused read/create/rollback check against test data.

An application-only container rollback does not reverse a migrated database or a restored PostgreSQL state.

## PostgreSQL backup

For the evaluation stack, create a custom PostgreSQL dump:

```sh
podman compose exec -T postgres \
  pg_dump -Fc -U foreversafe -d foreversafe >/secure/foreversafe.dump
```

Do not place the dump on an unencrypted public or shared volume. The dump contains opaque object metadata and
ciphertext, but it can still expose relationship and activity metadata.

The supported repeatable smoke also exports this dump and restores it into an isolated
`foreversafe_restore` database:

```sh
make hosted-smoke
```

The smoke verifies vault persistence, hosted restart, dump/restore, readiness loss and readiness recovery. It does
not measure or claim production RPO/RTO.

For a real operator backup, define:

- backup schedule and retained copies;
- PostgreSQL consistency point;
- auth-volume backup point;
- relationship and security-event audit retention;
- encryption and access control for the backup;
- target and recovery-time objectives;
- approval and restore fencing procedure.

## Restore fencing

A restore can move the database backward. The hosted service tracks a restore epoch and compartment fences. After a
restore, stale change cursors and fenced compartments must not silently accept writes.

Restore procedure:

1. Stop accepting user writes and preserve the pre-restore database and audit evidence.
2. Restore PostgreSQL and the auth-volume state together or document the separate points-in-time.
3. Reconcile relationship and account audit events.
4. Advance or record the restore epoch through the supported recovery procedure.
5. Inspect fenced compartments and unreconciled removals.
6. Require reviewed `reviewed_audit_seq` repair evidence before clearing a compartment fence.
7. Confirm `/ready` is UP and run a focused read/write check.

Do not directly clear `restore_fence` or edit restore state to make readiness pass. A repair is only complete after
the audit/removal state has been reviewed and the same restore epoch/cursor rules are satisfied.

The repository test gates are:

```sh
make recovery-exercise
make hosted-verification
```

`make recovery-exercise` covers epoch, fence and repeated-restore behavior in the repository. It does not replace
PostgreSQL PITR, standby failover or infrastructure RPO/RTO exercises.

## PostgreSQL restore into isolation

Create an isolated restore database for verification:

```sh
podman compose exec -T postgres createdb -U foreversafe foreversafe_restore
podman compose exec -T postgres pg_restore --clean --if-exists --no-owner --no-privileges \
  -U foreversafe -d foreversafe_restore </secure/foreversafe.dump
podman compose exec -T postgres psql -U foreversafe -d foreversafe_restore \
  -c 'SELECT vault_id FROM hosted_vaults LIMIT 20'
```

An isolated restore proves database transport and object visibility only. It does not prove live relationship
repair, auth-volume consistency or a production recovery fence.

Before replacing the live database, stop writes, stop the hosted process, preserve audit evidence and reconcile the
selected recovery point. Resuming with stale relationships or an uncleared restore fence is unsafe.

## Client vault recovery

For a local vault:

1. Obtain the latest `.fsv` vault export.
2. Obtain the matching owner key file and passphrase or the configured recovery circle.
3. Import only the copy with a trusted, independently established freshness state.
4. Stop if the app reports divergent or older history.
5. Download a new vault and key backup after successful recovery.

Use recovery contacts when owner access is lost:

```text
Create recovery request -> send vault and request out of band ->
verified contacts release shares -> reconstruct new owner access
```

Recovery never relays private key files or passphrases through the hosted service. Contacts must verify request
fingerprints over an independent trusted channel.

Without enough recovery shares or a matching owner key and passphrase, the vault is permanently inaccessible.
The hosted operator cannot reset passphrases or decrypt vault contents.

## Troubleshooting

| Symptom | Operator action |
|---|---|
| `/live` UP, `/ready` 503 | Check PostgreSQL, restore fence and recovery epoch; do not assume application failure. |
| PostgreSQL unavailable | Preserve process and audit evidence; stop writes; restore connectivity or database service. |
| Vault read fails after restore | Check restore epoch, stale cursor and compartment fence; compare client head history. |
| Vault write returns 423 or `restore_fence` | Stop retries, review the compartment audit/removal state and perform authorized repair. |
| Vault write returns 409 `epoch_changed` | Do not resend blindly; refresh/verify state and reconcile the restore epoch. |
| Identity is rejected | Verify issuer, audience, JWKS, immutable subject and active account binding; do not link by email. |
| Static client integrity warning | Do not enter a passphrase; stop delivery and compare bundle, pins and origin. |
| Missing vault or key | Locate an independent export or recovery circle; operator database backups do not supply client keys. |
| Divergent vault copies | Preserve both copies and reconcile them manually; do not overwrite one automatically. |

## Incident closure

Record:

- UTC timeline and trace IDs;
- stable problem codes and affected vault/compartment identifiers when authorized;
- PostgreSQL backup or restore point;
- auth-volume point;
- restore epoch and fenced-compartment state;
- containment and rollback actions;
- data-loss or metadata-exposure impact;
- recovery evidence and follow-up work.

Do not include tokens, request bodies, passphrases, key files or plaintext in incident records.
