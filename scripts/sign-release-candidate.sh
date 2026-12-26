#!/usr/bin/env bash
set -euo pipefail

CANDIDATE="${1:-}"
if [ -z "$CANDIDATE" ]; then
	echo "usage: scripts/sign-release-candidate.sh release-candidates/VERSION" >&2
	exit 2
fi

FINGERPRINT="${FOREVERSAFE_SIGNING_KEY_FINGERPRINT:-}"
if [ -z "$FINGERPRINT" ]; then
	echo "FOREVERSAFE_SIGNING_KEY_FINGERPRINT is required; production signing is not available in untrusted builds" >&2
	exit 2
fi
if ! command -v gpg >/dev/null 2>&1; then
	echo "gpg is required for release-manifest signing" >&2
	exit 2
fi

normalized=$(printf '%s' "$FINGERPRINT" | tr -d '[:space:]')
if ! gpg --batch --list-secret-keys "$normalized" >/dev/null 2>&1; then
	echo "the approved release signing secret key is unavailable; no signing occurred" >&2
	exit 2
fi

test -f "$CANDIDATE/provenance/provenance.txt"
test -f "$CANDIDATE/artifacts/SHA256SUMS"
grep -q '^label=UAT$' "$CANDIDATE/provenance/provenance.txt"

mkdir -p "$CANDIDATE/provenance"
gpg --batch --yes --armor --detach-sign \
	--local-user "$normalized" \
	--output "$CANDIDATE/artifacts/SHA256SUMS.asc" \
	"$CANDIDATE/artifacts/SHA256SUMS"
gpg --batch --armor --export "$normalized" >"$CANDIDATE/provenance/signing-public.asc"
cat >"$CANDIDATE/provenance/signing.txt" <<EOF
method=detached-gpg-sha256
signing_key_fingerprint=$normalized
signed_file=artifacts/SHA256SUMS
signature_file=artifacts/SHA256SUMS.asc
public_key_file=provenance/signing-public.asc
EOF

echo "Signed release manifest with $normalized"
