#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SRC="${ROOT_DIR}/web/dist/index.html"
DST="${ROOT_DIR}/desktop/src/index.html"

mkdir -p "$(dirname "${DST}")"
for asset in favicon.svg favicon.ico favicon-32x32.png apple-touch-icon.png icon-192.png icon-512.png site.webmanifest; do
  if [ -f "${ROOT_DIR}/web/dist/${asset}" ]; then
    cp -f "${ROOT_DIR}/web/dist/${asset}" "${ROOT_DIR}/desktop/src/${asset}"
  fi
done
python3 - "${SRC}" "${DST}" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
html = open(src, encoding="utf-8").read()
marker = "  <script>\n    const TOKEN_KEY"
inject = '  <script src="desktop-bridge.js"></script>\n' + marker
if marker not in html:
    raise SystemExit("marker not found in web/dist/index.html")
open(dst, "w", encoding="utf-8").write(html.replace(marker, inject, 1))
print(f"Synced {dst}")
PY
