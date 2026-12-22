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
  build

APP_PATH="$ROOT/.build/DerivedData/Build/Products/Release/KeySentry.app"
EXECUTABLE="$APP_PATH/Contents/MacOS/KeySentry"
PLUGIN="$APP_PATH/Contents/Helpers/age-plugin-keysentry"
ZIP_PATH="$ROOT/dist/KeySentry-macOS-universal.zip"

echo "[4/4] Verifying and packaging KeySentry.app..."
for BINARY in "$EXECUTABLE" "$PLUGIN"; do
  ARCHITECTURES="$(xcrun lipo -archs "$BINARY")"
  case "$ARCHITECTURES" in
    "arm64 x86_64"|"x86_64 arm64") echo "Verified architectures of $(basename "$BINARY"): $ARCHITECTURES" ;;
    *) echo "Expected arm64 and x86_64 in $BINARY, found: $ARCHITECTURES" >&2; exit 1 ;;
  esac
done
codesign --verify --deep --strict "$APP_PATH"

mkdir -p "$(dirname "$ZIP_PATH")"
PACKAGE_DIR="$(mktemp -d "$ROOT/dist/.keysentry-package.XXXXXX")"
trap 'rm -rf "$PACKAGE_DIR"' EXIT
ditto -c -k --sequesterRsrc --keepParent "$APP_PATH" "$PACKAGE_DIR/KeySentry.zip"
mv -f "$PACKAGE_DIR/KeySentry.zip" "$ZIP_PATH"
echo "[✓] Packaged: $ZIP_PATH"
