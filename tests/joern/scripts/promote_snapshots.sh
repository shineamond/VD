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

backup="${EXPECTED}.backup.$(date -u +%Y%m%dT%H%M%SZ)"
if find "$EXPECTED" -type f -name '*.json' -print -quit | grep -q .; then
  cp -a "$EXPECTED" "$backup"
  echo "Previous snapshots backed up to: $backup"
fi

rm -rf "$EXPECTED"
mkdir -p "$EXPECTED"
(
  cd "$candidate"
  find . -type f -name '*.json' -print0 | sort -z | while IFS= read -r -d '' file; do
    mkdir -p "${EXPECTED}/$(dirname -- "$file")"
    cp "$file" "${EXPECTED}/$file"
  done
)

echo "Snapshots promoted to: $EXPECTED"
echo "Review git diff before commit."
