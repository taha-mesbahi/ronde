#!/bin/bash
# Fetches the connection filter that Ronde.app carries: LuLu 4.6.0, exactly as Objective-See published it.
# Its fingerprint is checked here, and its signature again when the app is put together.
set -euo pipefail
cd "$(dirname "$0")"
VERSION=4.6.0
SUM=dae17df4829c0974376cba7d4340a6d69f0d54ab02e7f763cac81ba3f735c6f9
[ -d LuLu.app ] && { echo "LuLu.app is already here"; exit 0; }
work=$(mktemp -d)
trap 'hdiutil detach -quiet "$work/disk" 2>/dev/null || true; rm -rf "$work"' EXIT
curl -fsSL --proto '=https' -o "$work/LuLu.dmg" "https://github.com/objective-see/LuLu/releases/download/v$VERSION/LuLu_$VERSION.dmg"
echo "$SUM  $work/LuLu.dmg" | shasum -a 256 --check --quiet
hdiutil attach -quiet -nobrowse -readonly -mountpoint "$work/disk" "$work/LuLu.dmg"
ditto "$work/disk/LuLu.app" LuLu.app
codesign --verify --strict --deep LuLu.app
echo "LuLu.app $VERSION"
