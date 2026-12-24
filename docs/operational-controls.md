# Hosted operational controls

The hosted service separates client-signed vault history from operator-visible security events.

## Security events

The append-only `hosted_security_events` stream records:

- accepted writes: authenticated account, vault, object, version, body SHA-256 and action
- denied actions and authorization failures
- sign-in and account-state changes
- relationship changes
- key and owner-replacement events
- administrative actions

Events never contain vault contents, passphrases, tokens, private keys or ciphertext bodies. `bodySha256` is only a
hash of opaque bytes and can correlate an accepted write with a client-signed history entry.

## Retention and access

Operational events should be retained for at least the hosted audit period and stored separately from object bodies.
Only security operations staff may export or search events; application staff should not receive event-level account
data unless it is required for an incident.

Relationship, account-state and owner-replacement events must be written with their database transaction. A failure
that prevents an append-only relationship or security event is a 503 and neither commits nor acknowledges the action.

## Health

- `/live` means the process is running.
- `/ready` means the service can accept traffic after database and audit-stream checks.
- Health endpoints must not expose vault or account data.

## Generic telemetry

The server supports text or JSON `slog` output and a bounded `/metrics` endpoint in Prometheus text format. Every
HTTP response carries `X-Trace-ID`; access logs include `traceId` so a request can be correlated with an application
or security event. Metrics use fixed names and have no account, vault, object or request-ID labels.

This is vendor-neutral: no MOP, Loki, Tempo or Prometheus Remote Write client is built or required. Operators may ship
the JSON logs and text metrics to their own platform.

## Alerts and incident response

### Symptom thresholds

Alerts are rates and symptoms, not account or vault identifiers:

- 401 responses increase by more than 10 in a minute or 50 in 5 minutes
- 403/423/503 responses exceed 1% of requests for 5 minutes
- PostgreSQL or security-event insert latency exceeds 1 second for 5 minutes
- security-event insert failures are observed in any transaction
- `/ready` remains DOWN for 1 minute
- restore epoch changes while the service is not in an approved maintenance window

### Runbook

1. Check `/live`, `/ready`, database reachability and security-event insert counts.
2. Capture the trace ID, stable problem code and timestamp from the incident.
3. Confirm whether the failure affects writes, relationships, restores or telemetry only.
4. Fence writes if object or audit state cannot be verified; do not silently acknowledge removals or restores.
5. Roll back the deployment or restore only after preserving audit and security-event evidence.
6. Replay or reconcile from the audit stream and verify restore epoch and relationship state.
7. Resume writes only after `/ready` passes and a focused write/read check succeeds.
8. Record containment, impact, root-cause evidence and follow-up actions without request bodies or secrets.

### Restore exercise

For TASK-062, run point-in-time restore and standby-failover exercises in an isolated environment. Start by recording
the audit-stream watermark and database backup time, then fence writes and restore consistently. Replay relationship and
policy audit entries, allocate a new restore epoch, relist the compartment feed and run a read/write repair check. Repeat
the restore of the same backup to prove epochs do not repeat. Record elapsed standby and point-in-time recovery times,
RPO loss, RTO outcome, relationship and policy state, restore epoch, client rollback verdict and repair result.

The repeatable repository exercise is `make recovery-exercise`. It verifies the in-repository epoch, fence and repeated-
restore behavior; it does not replace production standby or point-in-time infrastructure.

## Hosted verification gate

Run `make hosted-verification` before a hosted release decision. It repeats the focused auth, authorization,
history, synchronization, hosted-store, browser, desktop, recovery and release-verification suites. The gate:

- covers service-managed and external identity bindings;
- exercises browser and desktop bundles;
- tests sharing, revocation, offline reconciliation, conflicts and restore epochs;
- tests migration and legacy vault compatibility;
- checks contract fields, raw object bodies, conditional writes and idempotency;
- rejects canary plaintext in HTTP responses and security-event JSON-lines export;
- runs the repository recovery exercise and committed-browser pin verification.

The gate does not prove that an external production standby meets RPO/RTO targets or that platform signing
credentials are valid. Record standby failover time, point-in-time restore time, RPO loss, RTO outcome, relationship
state, restore epoch and repair result for each infrastructure exercise separately. Browser delivery must also be
checked against the TLS, HSTS, CSP and atomic-publishing controls in
[release-security.md](release-security.md); a hostile origin can replace all browser code.

Backups do not recover a lost device private key or passphrase. Deleted ciphertext remains in backups until retention
expires, and the exercise must state retained backup age and purge behaviour separately from vault deletion semantics.

Alert on symptoms:

- rising 401/403/423/503 problem rates
- database or audit-stream write failures
- restore epoch changes
- repeated failed sign-in or relationship changes
- delayed or unavailable owner-replacement notifications
- liveness or readiness failure

An incident record should include the trace ID, stable error code, affected vault/object identifiers where authorized,
timeline, containment action and rollback decision. It must not include request bodies or secrets.
