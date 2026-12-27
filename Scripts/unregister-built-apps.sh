#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LSREGISTER=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister

# Xcode registers every app it builds with Launch Services, so the system would list copies next to the one in
# /Applications and might open .keysentry files with them. Run this before deleting .build: it needs the paths.
[[ -d "$ROOT/.build" ]] || exit 0
find "$ROOT/.build" -type d -name '*.app' -prune -exec "$LSREGISTER" -u {} \;
