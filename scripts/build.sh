#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
OUT="${WEBSITE_OUT:-$ROOT/website/dist}"

if [ -n "${WEBSITE_OUT:-}" ]; then
  if [ -e "$OUT" ] && { [ ! -d "$OUT" ] || [ -n "$(ls -A "$OUT")" ]; }; then
    printf 'WEBSITE_OUT must be a new or empty directory: %s\n' "$OUT" >&2
    exit 1
  fi
else
  rm -rf "$OUT"
fi
mkdir -p "$OUT/product" "$OUT/downloads" "$OUT/docs" "$OUT/security" "$OUT/wds"
OUT=$(CDPATH= cd -- "$OUT" && pwd)

cp "$ROOT/website/index.html" "$OUT/index.html"
cp "$ROOT/website/product/index.html" "$OUT/product/index.html"
cp "$ROOT/website/downloads/index.html" "$OUT/downloads/index.html"
cp "$ROOT/website/security/index.html" "$OUT/security/index.html"
cp "$ROOT/website/styles.css" "$OUT/styles.css"
cp "$ROOT/website/app.js" "$OUT/app.js"
cp "$ROOT/website/app-screenshot.png" "$OUT/app-screenshot.png"
cp "$ROOT/website/create-vault-screenshot.png" "$OUT/create-vault-screenshot.png"
cp "$ROOT/website/_headers" "$OUT/_headers"
cp "$ROOT/website/robots.txt" "$OUT/robots.txt"
cp "$ROOT/foreversafe.svg" "$OUT/foreversafe.svg"

cp "$ROOT/third_party/wds/wds.css" "$ROOT/third_party/wds/wds.js" "$ROOT/third_party/wds/theme-init.js" "$OUT/wds/"
cp -R "$ROOT/third_party/wds/tokens" "$ROOT/third_party/wds/base" \
  "$ROOT/third_party/wds/icons" "$ROOT/third_party/wds/components" "$OUT/wds/"

find "$OUT/wds" -name .DS_Store -delete

(cd "$ROOT" && go run ./cmd/foreversafe-website-docs "$ROOT" "$OUT")

ARCHIVE="$OUT.zip"
if [ -d "$ARCHIVE" ]; then
  printf 'Website archive path is a directory: %s\n' "$ARCHIVE" >&2
  exit 1
fi
ARCHIVE_TMP=$(mktemp "$ARCHIVE.tmp.XXXXXX")
trap 'rm -f "$ARCHIVE_TMP"' 0
(cd "$OUT" && zip -qr - .) > "$ARCHIVE_TMP"
mv -f "$ARCHIVE_TMP" "$ARCHIVE"

printf 'Built static website: %s\n' "$OUT"
printf 'Cloudflare Pages upload ZIP: %s\n' "$ARCHIVE"
