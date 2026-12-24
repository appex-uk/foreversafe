#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
OUT="${WEBSITE_OUT:-$ROOT/website/dist}"
export OUT

python3 - <<'PY'
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

out = Path(__import__("os").environ["OUT"]).resolve()
if not (out / "docs" / "index.html").is_file():
    raise SystemExit(f"Website documentation index missing: {out}")

class Parser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.ids = set()
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.add(attrs["id"])
        if tag in ("a", "link", "script", "img"):
            value = attrs.get("href") or attrs.get("src")
            if value:
                self.links.append(value)

pages = {}
for html in sorted(out.rglob("*.html")):
    parser = Parser()
    parser.feed(html.read_text())
    pages[html] = parser

missing = []
for html, parser in pages.items():
    for link in parser.links:
        target = urlsplit(link)
        if target.scheme or target.netloc:
            continue
        path = unquote(target.path)
        if not path:
            resolved = html
        elif path.startswith("/"):
            resolved = (out / path.lstrip("/")).resolve()
        else:
            resolved = (html.parent / path).resolve()
        if resolved.is_dir():
            resolved = resolved / "index.html"
        if not resolved.is_relative_to(out) or not resolved.is_file():
            missing.append((str(html.relative_to(out)), link))
        elif target.fragment and resolved in pages and unquote(target.fragment) not in pages[resolved].ids:
            missing.append((str(html.relative_to(out)), link))

if missing:
    for page, link in missing:
        print(f"MISSING {page}: {link}")
    raise SystemExit(1)

print("Website local links resolve.")
PY
