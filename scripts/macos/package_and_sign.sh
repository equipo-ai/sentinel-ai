#!/usr/bin/env bash
set -euo pipefail

# Sentinel-IA macOS Packaging, Inside-Out Code Signing & Notarization Script
# Zero hardcoded secrets: credentials come from flags, env vars, or macOS Keychain profile.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

APP_PATH="${REPO_ROOT}/ui/src-tauri/target/release/bundle/macos/Sentinel-IA.app"
OUT_DIR="${REPO_ROOT}/dist/macos"
IDENTITY="${APPLE_SIGNING_IDENTITY:-}"
AD_HOC=0
NOTARIZE=0
NOTARY_PROFILE="${APPLE_NOTARY_PROFILE:-sentinel-notary}"
DRY_RUN=0
SKIP_BUILD=0
ENTITLEMENTS="${REPO_ROOT}/ui/src-tauri/Entitlements.plist"
VOL_NAME="Sentinel-IA"
DMG_NAME="Sentinel-IA-macos.dmg"

usage() {
  cat <<'EOF'
Usage: package_and_sign.sh [options]

Options:
  --app <path>              Path to Sentinel-IA.app bundle
  --out-dir <dir>           Output directory for signed .dmg
  --identity <cert-name>    Developer ID Application certificate (or APPLE_SIGNING_IDENTITY)
  --ad-hoc                  Sign locally with ad-hoc identity (-) for local testing
  --notarize                Submit .dmg to Apple notarytool & staple ticket
  --notary-profile <name>   Keychain profile created by notarize_setup.sh (default: sentinel-notary)
  --skip-build              Skip compiling sentinel-policy and bin/sentinel
  --dry-run                 Validate inputs and print planned commands without executing
  -h, --help                Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --app) APP_PATH="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --identity) IDENTITY="$2"; shift 2 ;;
    --ad-hoc) AD_HOC=1; shift ;;
    --notarize) NOTARIZE=1; shift ;;
    --notary-profile) NOTARY_PROFILE="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[DRY-RUN]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

if [[ "$AD_HOC" -eq 1 ]]; then
  SIGN_ID="-"
  if [[ "$NOTARIZE" -eq 1 ]]; then
    echo "Error: --notarize cannot be combined with --ad-hoc (requires Developer ID Application cert)." >&2
    exit 2
  fi
elif [[ -n "$IDENTITY" ]]; then
  SIGN_ID="$IDENTITY"
elif [[ "$DRY_RUN" -eq 1 ]]; then
  SIGN_ID="Developer ID Application: EXAMPLE (TEAMID)"
else
  echo "Error: specify --ad-hoc or --identity <Developer ID Application cert>." >&2
  exit 2
fi

if [[ ! -f "$ENTITLEMENTS" ]]; then
  echo "Error: entitlements file not found: $ENTITLEMENTS" >&2
  exit 2
fi

if [[ "$DRY_RUN" -eq 0 && ! -d "$APP_PATH" ]]; then
  echo "Error: app bundle not found: $APP_PATH" >&2
  echo "Build it first with: cd ui && npm run tauri build" >&2
  exit 2
fi

SENTINEL_GO_BIN="${REPO_ROOT}/bin/sentinel"
SENTINEL_POLICY_BIN="${REPO_ROOT}/security/rust-sandbox/target/release/sentinel-policy"
BUNDLE_BIN_DIR="${APP_PATH}/Contents/Resources/bin"
DMG_PATH="${OUT_DIR}/${DMG_NAME}"

if [[ "$SKIP_BUILD" -eq 0 ]]; then
  echo "==> Building Sentinel-IA Rust policy engine & Go CLI"
  run make -C "$REPO_ROOT" build
fi

echo "==> Embedding signed helper binaries into bundle: ${BUNDLE_BIN_DIR}"
run mkdir -p "$BUNDLE_BIN_DIR"
run cp "$SENTINEL_POLICY_BIN" "${BUNDLE_BIN_DIR}/sentinel-policy"
run cp "$SENTINEL_GO_BIN" "${BUNDLE_BIN_DIR}/sentinel"
run chmod 755 "${BUNDLE_BIN_DIR}/sentinel-policy" "${BUNDLE_BIN_DIR}/sentinel"

sign_flags=(--force --options runtime)
if [[ "$AD_HOC" -eq 0 ]]; then
  sign_flags+=(--timestamp)
fi

echo "==> Signing binaries inside-out with identity: ${SIGN_ID}"
run codesign "${sign_flags[@]}" --sign "$SIGN_ID" "${BUNDLE_BIN_DIR}/sentinel-policy"
run codesign "${sign_flags[@]}" --sign "$SIGN_ID" "${BUNDLE_BIN_DIR}/sentinel"
run codesign "${sign_flags[@]}" --entitlements "$ENTITLEMENTS" --sign "$SIGN_ID" "$APP_PATH"

echo "==> Verifying .app code signature strictly"
run codesign --verify --deep --strict --verbose=2 "$APP_PATH"

echo "==> Creating compressed DMG: ${DMG_PATH}"
run mkdir -p "$OUT_DIR"
STAGING_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sentinel-dmg-XXXXXX")"
trap 'rm -rf "$STAGING_DIR"' EXIT
run cp -R "$APP_PATH" "${STAGING_DIR}/"
run ln -s /Applications "${STAGING_DIR}/Applications"
run hdiutil create -volname "$VOL_NAME" -srcfolder "$STAGING_DIR" -ov -format UDZO "$DMG_PATH"

if [[ "$AD_HOC" -eq 0 ]]; then
  echo "==> Signing DMG"
  run codesign --force --timestamp --sign "$SIGN_ID" "$DMG_PATH"
  run codesign --verify --strict --verbose=2 "$DMG_PATH"
fi

if [[ "$NOTARIZE" -eq 1 ]]; then
  echo "==> Submitting DMG for Apple notarization (profile: ${NOTARY_PROFILE})"
  run xcrun notarytool submit "$DMG_PATH" --keychain-profile "$NOTARY_PROFILE" --wait
  echo "==> Stapling notarization ticket"
  run xcrun stapler staple "$DMG_PATH"
  run xcrun stapler validate "$DMG_PATH"
  echo "==> Assessing DMG with Gatekeeper"
  run spctl --assess --type open --context context:primary-signature --verbose=2 "$DMG_PATH"
fi

echo "==> Done: ${DMG_PATH}"
