#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

usage() {
  echo "Usage: $0 [--skip-tests]" >&2
  echo "  --skip-tests  Skip KeySentryKit unit tests and build directly" >&2
}

SKIP_TESTS=0
for arg in "$@"; do
  case "$arg" in
    --skip-tests) SKIP_TESTS=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; usage; exit 2 ;;
  esac
done

if [[ "$SKIP_TESTS" -eq 1 ]]; then
  echo "[1/4] Skipping KeySentryKit unit tests (--skip-tests)"
else
  echo "[1/4] Running KeySentryKit unit tests..."
  swift test --package-path Packages/KeySentryKit
fi

PACKAGE_DIR=""
cleanup() {
  if [[ -n "$PACKAGE_DIR" ]]; then rm -rf "$PACKAGE_DIR"; fi
  bash "$ROOT/Scripts/unregister-built-apps.sh"
}
trap cleanup EXIT

echo "[2/4] Generating Xcode project via XcodeGen..."
xcodegen generate

echo "[3/4] Building KeySentry.app (Universal Release, ad-hoc signed)..."
xcodebuild \
  -project KeySentry.xcodeproj \
  -scheme KeySentry \
  -configuration Release \
  -destination 'generic/platform=macOS' \
  -derivedDataPath .build/DerivedData \
  ARCHS="arm64 x86_64" \
  ONLY_ACTIVE_ARCH=NO \
  CODE_SIGN_IDENTITY="-" \
  CODE_SIGNING_ALLOWED=YES \
  CODE_SIGN_INJECT_BASE_ENTITLEMENTS=NO \
  build

APP_PATH="$ROOT/.build/DerivedData/Build/Products/Release/KeySentry.app"
EXECUTABLE="$APP_PATH/Contents/MacOS/KeySentry"
PLUGIN="$APP_PATH/Contents/Helpers/age-plugin-keysentry"
# Read from the built app, so the file name always matches the version that ships (set in project.yml).
VERSION="$(plutil -extract CFBundleShortVersionString raw "$APP_PATH/Contents/Info.plist")"
ZIP_PATH="$ROOT/dist/KeySentry-$VERSION-macOS-universal.zip"

echo "[4/4] Verifying and packaging KeySentry.app..."
for BINARY in "$EXECUTABLE" "$PLUGIN"; do
  ARCHITECTURES="$(xcrun lipo -archs "$BINARY")"
  case "$ARCHITECTURES" in
    "arm64 x86_64"|"x86_64 arm64") echo "Verified architectures of $(basename "$BINARY"): $ARCHITECTURES" ;;
    *) echo "Expected arm64 and x86_64 in $BINARY, found: $ARCHITECTURES" >&2; exit 1 ;;
  esac
done
codesign --verify --deep --strict "$APP_PATH"
# Xcode adds get-task-allow by default. It lets other processes of the same user attach and read
# unlocked keys from memory, so it must never ship.
for BINARY in "$EXECUTABLE" "$PLUGIN"; do
  ENTITLEMENTS="$(codesign -d --entitlements - --xml "$BINARY" 2>/dev/null)"
  if [[ "$ENTITLEMENTS" == *com.apple.security.get-task-allow* ]]; then
    echo "Debug entitlement get-task-allow found in $BINARY" >&2; exit 1
  fi
done

mkdir -p "$(dirname "$ZIP_PATH")"
PACKAGE_DIR="$(mktemp -d "$ROOT/dist/.keysentry-package.XXXXXX")"
ditto -c -k --sequesterRsrc --keepParent "$APP_PATH" "$PACKAGE_DIR/KeySentry.zip"
mv -f "$PACKAGE_DIR/KeySentry.zip" "$ZIP_PATH"
(cd "$ROOT/dist" && shasum -a 256 "$(basename "$ZIP_PATH")" > SHA256SUMS)
echo "[✓] Packaged: $ZIP_PATH"
