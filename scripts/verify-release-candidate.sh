#!/usr/bin/env bash
set -euo pipefail

CANDIDATE="${1:-}"
if [ -z "$CANDIDATE" ]; then
	echo "usage: scripts/verify-release-candidate.sh release-candidates/VERSION" >&2
	exit 2
fi

test -f "$CANDIDATE/provenance/provenance.txt"
test -f "$CANDIDATE/artifacts/SHA256SUMS"
grep -q '^label=UAT$' "$CANDIDATE/provenance/provenance.txt"

cd "$CANDIDATE/artifacts"
if command -v shasum >/dev/null 2>&1; then
	shasum -a 256 -c SHA256SUMS
elif command -v sha256sum >/dev/null 2>&1; then
	sha256sum -c SHA256SUMS
else
	echo "no SHA-256 verifier available" >&2
	exit 2
fi
cd ../../

if [ -f "$CANDIDATE/artifacts/SHA256SUMS.asc" ]; then
	test -f "$CANDIDATE/provenance/signing-public.asc"
	test -f "$CANDIDATE/provenance/signing.txt"
	grep -q '^method=detached-gpg-sha256$' "$CANDIDATE/provenance/signing.txt"
	command -v gpg >/dev/null 2>&1 || {
		echo "gpg is required to verify the signed release manifest" >&2
		exit 2
	}

	keyring=$(mktemp)
	trap 'rm -f "$keyring"' EXIT
	gpg --batch --no-default-keyring --keyring "$keyring" --import "$CANDIDATE/provenance/signing-public.asc"
	gpg --batch --no-default-keyring --keyring "$keyring" \
		--verify "$CANDIDATE/artifacts/SHA256SUMS.asc" "$CANDIDATE/artifacts/SHA256SUMS"
	echo "Verified signed UAT release manifest: $CANDIDATE"
else
	echo "WARNING: unsigned UAT checksums; SHA-256SUMS is integrity evidence, not authentication" >&2
	echo "Verified unsigned UAT release candidate: $CANDIDATE"
fi
