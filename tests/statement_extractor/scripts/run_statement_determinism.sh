#!/usr/bin/env bash
set -euo pipefail

STATEMENT_SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd -- "${STATEMENT_SCRIPT_DIR}/../../.." && pwd -P)"
# shellcheck disable=SC1091
source "${ROOT}/tests/joern/scripts/common.sh"

run_dir="$(new_run_dir statement-determinism)"
for index in 1 2; do
  STATEMENT_OUTPUT_DIR="${run_dir}/run-${index}" \
  STATEMENT_SKIP_GOLDEN=1 \
    "${STATEMENT_SCRIPT_DIR}/run_probe.sh"
done

python3 "${STATEMENT_SCRIPT_DIR}/statement_golden.py" compare \
  "${run_dir}/run-1/summary/statement-candidates" \
  "${run_dir}/run-2/summary/statement-candidates"

echo "Statement determinism: PASS"
echo "Artifacts: ${run_dir}"
