#!/usr/bin/env bash
# Copy avangard_detectors into <app>/bin/lib/avangard_detectors (RM-041.3).
# Usage: tools/vendor.sh <path to Splunk app>
set -euo pipefail
APP="${1:?usage: tools/vendor.sh <path to Splunk app>}"
SRC="$(cd "$(dirname "$0")/.." && pwd)/avangard_detectors"
DST="$APP/bin/lib/avangard_detectors"
[ -d "$APP/default" ] || { echo "not a Splunk app: $APP" >&2; exit 1; }
mkdir -p "$APP/bin/lib"
rm -rf "$DST"
cp -r "$SRC" "$DST"
find "$DST" -name '__pycache__' -prune -exec rm -rf {} +
VER=$(python3 -c "import re;print(re.search(r'__version__ = \"([^\"]+)\"', open('$SRC/__init__.py').read()).group(1))")
echo "avangard_detectors $VER -> $DST"
