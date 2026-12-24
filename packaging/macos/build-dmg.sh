#!/bin/bash
# Build a macOS installer DMG that installs `qualys` into /usr/local/bin.
#
# Usage:
#   packaging/macos/build-dmg.sh <qualys-binary> <version-or-tag> <output-dmg-path>
#
# Creates a component package that copies the binary to /usr/local/bin
# (replacing any existing qualys or qualys-cli there via preinstall), wraps
# it in a DMG, and prints the paths it wrote.
#
# Optional signing (set by the release workflow when a keychain is loaded):
#   CODESIGN_IDENTITY           Developer ID Application identity (hash or name)
#   CODESIGN_INSTALLER_IDENTITY Developer ID Installer identity (preferred for .pkg)
#   CODESIGN_KEYCHAIN           Keychain path containing those identities
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <qualys-binary> <version-or-tag> <output-dmg>" >&2
  exit 2
fi

BIN="$1"
TAG="$2"
OUT_DMG="$3"

if [ ! -f "$BIN" ] || [ ! -x "$BIN" ]; then
  echo "error: binary not found or not executable: $BIN" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPTS="$ROOT/packaging/macos/scripts"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/qualys-dmg.XXXXXX")"
cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT

PKG_ROOT="$STAGE/payload"
mkdir -p "$PKG_ROOT/usr/local/bin"
cp "$BIN" "$PKG_ROOT/usr/local/bin/qualys"
chmod 755 "$PKG_ROOT/usr/local/bin/qualys"

# Version for pkgbuild must be digits and dots (no leading v).
PKG_VERSION="${TAG#v}"
IDENTIFIER="com.danieldejager.qualys-cli"
PKG_UNSIGNED="$STAGE/qualys-cli-${PKG_VERSION}-unsigned.pkg"
PKG="$STAGE/qualys-cli-${PKG_VERSION}.pkg"

chmod 755 "$SCRIPTS/preinstall"
pkgbuild \
  --root "$PKG_ROOT" \
  --scripts "$SCRIPTS" \
  --identifier "$IDENTIFIER" \
  --version "$PKG_VERSION" \
  --install-location / \
  "$PKG_UNSIGNED"

# Sign the component package when an identity is available.
if [ -n "${CODESIGN_INSTALLER_IDENTITY:-}" ]; then
  productsign_args=(--sign "$CODESIGN_INSTALLER_IDENTITY")
  if [ -n "${CODESIGN_KEYCHAIN:-}" ]; then
    productsign_args+=(--keychain "$CODESIGN_KEYCHAIN")
  fi
  productsign "${productsign_args[@]}" "$PKG_UNSIGNED" "$PKG"
  rm -f "$PKG_UNSIGNED"
elif [ -n "${CODESIGN_IDENTITY:-}" ]; then
  cp "$PKG_UNSIGNED" "$PKG"
  rm -f "$PKG_UNSIGNED"
  codesign_args=(--force --sign "$CODESIGN_IDENTITY" --timestamp)
  if [ -n "${CODESIGN_KEYCHAIN:-}" ]; then
    codesign_args+=(--keychain "$CODESIGN_KEYCHAIN")
  fi
  codesign "${codesign_args[@]}" "$PKG"
  codesign --verify --verbose=2 "$PKG"
else
  mv "$PKG_UNSIGNED" "$PKG"
fi

# Staging folder that becomes the DMG contents.
VOL="qualys-cli ${PKG_VERSION}"
DMG_ROOT="$STAGE/dmgroot"
mkdir -p "$DMG_ROOT"
cp "$PKG" "$DMG_ROOT/Install qualys-cli.pkg"
cp "$ROOT/LICENSE" "$DMG_ROOT/LICENSE.txt"
cat > "$DMG_ROOT/README.txt" <<EOF
qualys-cli ${PKG_VERSION} for macOS

Double-click "Install qualys-cli.pkg" and follow the prompts.
The installer places the qualys binary at /usr/local/bin/qualys
(replacing any existing qualys or qualys-cli in that directory).

After installing, open a new Terminal window and run:

  qualys --version
EOF

# Build a read-only compressed UDZO DMG.
rm -f "$OUT_DMG"
hdiutil create \
  -volname "$VOL" \
  -srcfolder "$DMG_ROOT" \
  -ov \
  -format UDZO \
  "$OUT_DMG"

if [ -n "${CODESIGN_IDENTITY:-}" ]; then
  codesign_args=(--force --sign "$CODESIGN_IDENTITY" --timestamp)
  if [ -n "${CODESIGN_KEYCHAIN:-}" ]; then
    codesign_args+=(--keychain "$CODESIGN_KEYCHAIN")
  fi
  codesign "${codesign_args[@]}" "$OUT_DMG"
  codesign --verify --verbose=2 "$OUT_DMG"
fi

echo "wrote $OUT_DMG"
