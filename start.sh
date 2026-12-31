#!/bin/sh
set -eu
umask 077

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$SCRIPT_DIR"

BIN_PATH="./parsa"

if [ -L "$BIN_PATH" ] || [ ! -f "$BIN_PATH" ]; then
    echo "[FATAL] Prebuilt binary '$BIN_PATH' not found in $SCRIPT_DIR." >&2
    exit 1
fi

if [ ! -x "$BIN_PATH" ]; then chmod u+x "$BIN_PATH" 2>/dev/null || true; fi

if [ ! -x "$BIN_PATH" ]; then
    echo "[FATAL] Prebuilt binary '$BIN_PATH' is not executable." >&2
    exit 1
fi

export RUST_LOG="${RUST_LOG:-info}"

exec "$BIN_PATH" "$@"
