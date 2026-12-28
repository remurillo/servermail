#!/bin/sh
set -e

KEY_SRC="/usr/share/servermail-desktop/servermail.gpg"
KEY_DST="/usr/share/keyrings/servermail.gpg"
LIST_FILE="/etc/apt/sources.list.d/servermail.list"

if [ -f "$KEY_SRC" ]; then
  install -d -m 0755 /usr/share/keyrings
  install -m 0644 "$KEY_SRC" "$KEY_DST"
  if [ ! -f "$LIST_FILE" ]; then
    printf 'deb [arch=amd64 signed-by=%s] https://repo.servermail.es/apt stable main\n' "$KEY_DST" > "$LIST_FILE"
    chmod 0644 "$LIST_FILE"
  elif grep -q 'https://servermail\.es/apt' "$LIST_FILE" 2>/dev/null; then
    sed -i 's|https://servermail\.es/apt|https://repo.servermail.es/apt|g' "$LIST_FILE"
    chmod 0644 "$LIST_FILE"
  fi
fi
