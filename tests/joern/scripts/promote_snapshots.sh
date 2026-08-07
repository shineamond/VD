#!/usr/bin/env bash
set -euo pipefail
# shellcheck disable=SC1091
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/common.sh"

candidate="${1:-}"
if [[ -z "$candidate" || ! -d "$candidate" ]]; then
  echo "Usage: $0 <canonical-candidate-dir>" >&2
  exit 2
fi
candidate="$(cd -- "$candidate" && pwd -P)"

python3 "$SCRIPT_DIR/validate.py" --canonical "$candidate" --invariants "$INVARIANTS"

backup="${GOLDEN_SNAPSHOTS}.backup.$(date -u +%Y%m%dT%H%M%SZ)"
if find "$GOLDEN_SNAPSHOTS" -type f -name '*.json' -print -quit | grep -q .; then
  cp -a "$GOLDEN_SNAPSHOTS" "$backup"
  echo "Previous snapshots backed up to: $backup"
fi

rm -rf "$GOLDEN_SNAPSHOTS"
mkdir -p "$GOLDEN_SNAPSHOTS"
(
  cd "$candidate"
  find . -type f -name '*.json' -print0 | sort -z | while IFS= read -r -d '' file; do
    mkdir -p "${GOLDEN_SNAPSHOTS}/$(dirname -- "$file")"
    cp "$file" "${GOLDEN_SNAPSHOTS}/$file"
  done
)

python3 "$SCRIPT_DIR/generate_golden_manifest.py"

echo "Snapshots promoted to: $GOLDEN_SNAPSHOTS"
echo "Review git diff before commit."
