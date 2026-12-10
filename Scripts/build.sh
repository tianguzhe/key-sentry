#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "[1/3] Running KeySentryKit unit tests..."
swift test --package-path Packages/KeySentryKit

echo "[2/3] Generating Xcode project via XcodeGen..."
xcodegen generate

echo "[3/3] Building KeySentry.app (Release, ad-hoc signed)..."
xcodebuild \
  -project KeySentry.xcodeproj \
  -scheme KeySentry \
  -configuration Release \
  -derivedDataPath .build/DerivedData \
  CODE_SIGN_IDENTITY="-" \
  CODE_SIGNING_ALLOWED=YES \
  build

APP_PATH="$ROOT/.build/DerivedData/Build/Products/Release/KeySentry.app"
echo "[✓] Built: $APP_PATH"
