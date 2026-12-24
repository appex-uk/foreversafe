#!/bin/sh
set -eu

COMPOSE="podman compose -f compose.yaml"
PASSWORD="${FOREVERSAFE_POSTGRES_PASSWORD:-}"
if [ -z "$PASSWORD" ]; then
	PASSWORD="$(openssl rand -hex 32)"
fi
export FOREVERSAFE_POSTGRES_PASSWORD="$PASSWORD"

ACCOUNT_ID=11111111-1111-1111-1111-111111111111
ISSUER=https://issuer.example
SUBJECT=task100-subject
VAULT_ID_HEX=01010101010101010101010101010101
VAULT_ID_B64=AQEBAQEBAQEBAQEBAQEBAQ
COOKIE=/tmp/foreversafe-hosted-smoke.cookies
HEADERS=/tmp/foreversafe-hosted-smoke.headers
DUMP=/tmp/foreversafe-hosted-smoke.dump

cleanup() {
	status=$?
	if [ "${KEEP_HOSTED_SMOKE_STACK:-}" != "1" ]; then
		$COMPOSE down -v >/dev/null 2>&1 || true
		podman volume rm -f foreversafe_hosted-auth >/dev/null 2>&1 || true
	fi
	rm -f "$COOKIE" "$HEADERS" "$DUMP"
	exit "$status"
}
trap cleanup EXIT INT TERM

command -v podman >/dev/null 2>&1 || { echo "podman is required" >&2; exit 2; }
command -v curl >/dev/null 2>&1 || { echo "curl is required" >&2; exit 2; }
command -v openssl >/dev/null 2>&1 || { echo "openssl is required" >&2; exit 2; }

$COMPOSE down -v >/dev/null 2>&1 || true
podman build --target hosted -t foreversafe_hosted:latest .
podman build --target static -t foreversafe_web:latest .
$COMPOSE up -d postgres

for i in $(seq 1 60); do
	podman compose -f compose.yaml exec -T postgres pg_isready -U foreversafe -d foreversafe >/dev/null 2>&1 && break
	if [ "$i" = "60" ]; then
		echo "PostgreSQL did not become healthy" >&2
		exit 1
	fi
	sleep 1
done

podman volume rm -f foreversafe_hosted-auth >/dev/null 2>&1 || true
podman volume create foreversafe_hosted-auth >/dev/null
podman run --rm \
	-v foreversafe_hosted-auth:/var/lib/foreversafe/auth \
	foreversafe_hosted:latest bootstrap-admin \
	-auth-dir /var/lib/foreversafe/auth \
	-account-id "$ACCOUNT_ID" \
	-issuer "$ISSUER" \
	-subject "$SUBJECT" \
	-vault-id "$VAULT_ID_HEX"

$COMPOSE up -d hosted web

for i in $(seq 1 60); do
	if curl -fsS http://127.0.0.1:8080/live >/dev/null &&
	   curl -fsS http://127.0.0.1:8080/ready >/dev/null &&
	   curl -fsS -I http://127.0.0.1:8081/ >/dev/null 2>&1; then
		break
	fi
	if [ "$i" = "60" ]; then
		echo "deployment did not become healthy" >&2
		exit 1
	fi
	sleep 1
done

curl -fsS -c "$COOKIE" -D "$HEADERS" \
	-H 'Content-Type: application/json' \
	-d "{\"issuer\":\"$ISSUER\",\"subject\":\"$SUBJECT\",\"auth_time\":1766329440}" \
	http://127.0.0.1:8080/api/v1/auth/sessions >/tmp/foreversafe-hosted-smoke.signin
grep -q '"account_id"' /tmp/foreversafe-hosted-smoke.signin || {
	echo "bootstrap sign-in failed: $(cat /tmp/foreversafe-hosted-smoke.signin)" >&2
	exit 1
}
CSRF=$(grep -i '^X-Csrf-Token:' "$HEADERS" | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r')
test -n "$CSRF" || { echo "bootstrap sign-in omitted CSRF token" >&2; exit 1; }

LIST_STATUS=$(curl -sS -o /tmp/foreversafe-hosted-smoke.vaults -w '%{http_code}' -b "$COOKIE" \
	http://127.0.0.1:8080/api/v1/vaults)
test "$LIST_STATUS" = "200" || {
	echo "vault list failed: HTTP $LIST_STATUS $(cat /tmp/foreversafe-hosted-smoke.vaults)" >&2
	exit 1
}

ROOT=$(go run ./scripts/smoke-root "$VAULT_ID_B64")
ROOT_B64=$(printf '%s' "$ROOT" | base64 | tr -d '\n')
CREATE_STATUS=$(curl -sS -o /tmp/foreversafe-hosted-smoke.create -w '%{http_code}' \
	-b "$COOKIE" -H "Csrf-Token: $CSRF" -H 'Content-Type: application/json' \
	-H 'Idempotency-Key: task100-create' \
	-d "{\"vaultId\":\"$VAULT_ID_HEX\",\"entries\":[{\"objectId\":\"root\",\"operation\":\"put\",\"expectedVersion\":0,\"body\":\"$ROOT_B64\"}]}" \
	http://127.0.0.1:8080/api/v1/vaults)
test "$CREATE_STATUS" = "201" || {
	echo "vault create failed: HTTP $CREATE_STATUS $(cat /tmp/foreversafe-hosted-smoke.create)" >&2
	exit 1
}

GET_STATUS=$(curl -sS -o /tmp/foreversafe-hosted-smoke.vault -w '%{http_code}' -b "$COOKIE" \
	"http://127.0.0.1:8080/api/v1/vaults/$VAULT_ID_HEX")
test "$GET_STATUS" = "200" || {
	echo "vault read failed: HTTP $GET_STATUS $(cat /tmp/foreversafe-hosted-smoke.vault)" >&2
	exit 1
}

$COMPOSE restart hosted >/dev/null
for i in $(seq 1 60); do
	curl -fsS http://127.0.0.1:8080/ready >/dev/null && break
	if [ "$i" = "60" ]; then
		echo "hosted service did not restart" >&2
		exit 1
	fi
	sleep 1
done
RESTART_STATUS=$(curl -sS -o /tmp/foreversafe-hosted-smoke.after-restart -w '%{http_code}' -b "$COOKIE" \
	"http://127.0.0.1:8080/api/v1/vaults/$VAULT_ID_HEX")
test "$RESTART_STATUS" = "200"

$COMPOSE exec -T postgres pg_dump -Fc -U foreversafe -d foreversafe >"$DUMP"
test -s "$DUMP"
$COMPOSE exec -T postgres createdb -U foreversafe foreversafe_restore
$COMPOSE exec -T postgres pg_restore --clean --if-exists --no-owner --no-privileges \
	-U foreversafe -d foreversafe_restore <"$DUMP"
$COMPOSE exec -T postgres psql -U foreversafe -d foreversafe_restore -Atc \
	"SELECT vault_id FROM hosted_vaults WHERE vault_id='$VAULT_ID_HEX';" |
	grep -q "$VAULT_ID_HEX"

$COMPOSE stop postgres >/dev/null
DOWN_STATUS=$(curl -sS -o /tmp/foreversafe-hosted-smoke.down -w '%{http_code}' \
	http://127.0.0.1:8080/ready)
test "$DOWN_STATUS" = "503"
$COMPOSE start postgres >/dev/null
for i in $(seq 1 60); do
	curl -fsS http://127.0.0.1:8080/ready >/dev/null && break
	sleep 1
done

rm -f /tmp/foreversafe-hosted-smoke.signin /tmp/foreversafe-hosted-smoke.vaults \
	/tmp/foreversafe-hosted-smoke.create /tmp/foreversafe-hosted-smoke.vault \
	/tmp/foreversafe-hosted-smoke.after-restart /tmp/foreversafe-hosted-smoke.down

echo "hosted self-hosted smoke passed"
