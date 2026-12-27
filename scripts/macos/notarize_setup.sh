#!/usr/bin/env bash
set -euo pipefail

# Stores Apple Notary Tool credentials safely in the macOS login Keychain.
# No secrets are ever written to disk or committed to git.

PROFILE="${APPLE_NOTARY_PROFILE:-sentinel-notary}"

if [[ $# -ge 1 && ( "$1" == "-h" || "$1" == "--help" ) ]]; then
  cat <<'EOF'
Usage: APPLE_ID=... APPLE_TEAM_ID=... APPLE_APP_PASSWORD=... ./scripts/macos/notarize_setup.sh [profile-name]

Stores notarization credentials in the macOS Keychain via `xcrun notarytool store-credentials`.
EOF
  exit 0
fi

if [[ $# -ge 1 ]]; then
  PROFILE="$1"
fi

: "${APPLE_ID:?Set APPLE_ID environment variable}"
: "${APPLE_TEAM_ID:?Set APPLE_TEAM_ID environment variable}"
: "${APPLE_APP_PASSWORD:?Set APPLE_APP_PASSWORD (app-specific password) environment variable}"

xcrun notarytool store-credentials "$PROFILE" \
  --apple-id "$APPLE_ID" \
  --team-id "$APPLE_TEAM_ID" \
  --password "$APPLE_APP_PASSWORD"

echo "Stored notarization profile '${PROFILE}' in macOS Keychain."
