#!/usr/bin/env bash
set -euo pipefail
# shellcheck disable=SC1091
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/common.sh"

run_dir="$(new_run_dir golden)"
mkdir -p "${run_dir}/cpg" "${run_dir}/raw" "${run_dir}/canonical"

parse_cpg "${ROOT}/tests/joern/fixtures/c" "${run_dir}/cpg/c.bin"
parse_cpg "${ROOT}/tests/joern/fixtures/cpp" "${run_dir}/cpg/cpp.bin"

extract_cases "${run_dir}/cpg/c.bin" "$CASES_TSV" c "${run_dir}/raw" "${run_dir}/isolate-c"
extract_cases "${run_dir}/cpg/cpp.bin" "$CASES_TSV" cpp "${run_dir}/raw" "${run_dir}/isolate-cpp"
canonicalize "${run_dir}/raw" "${run_dir}/canonical"
validate_canonical "${run_dir}/canonical"
capture_toolchain "${run_dir}/toolchain.json"

echo "Golden suite: PASS"
echo "Canonical candidate: ${run_dir}/canonical"
if ! find "$GOLDEN_SNAPSHOTS" -type f -name '*.json' -print -quit | grep -q .; then
  echo "NOTE: exact snapshots are not initialized. Review candidate, then run:"
  echo "  ${SCRIPT_DIR}/promote_snapshots.sh ${run_dir}/canonical"
fi
