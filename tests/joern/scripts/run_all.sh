#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd -- "${SCRIPT_DIR}/../../.." && pwd -P)"

python3 "${SCRIPT_DIR}/generate_golden_manifest.py" --check
"${SCRIPT_DIR}/check_environment.sh"
python3 -m unittest "${SCRIPT_DIR}/test_python_tools.py"
"${SCRIPT_DIR}/run_headless_smoke.sh"
"${SCRIPT_DIR}/run_golden.sh"
"${SCRIPT_DIR}/run_determinism.sh"

python3 - "${ROOT}/artifacts/qualification_report.json" <<'PY'
import json, sys
from pathlib import Path
out = Path(sys.argv[1])
root = out.parent.parent
snapshot_count = len(list((root / "tests/joern/golden/joern_base_golden/snapshots").rglob("*.json")))
data = {
  "schema_version": 1,
  "suite_name": "joern_base_golden",
  "status": "pass",
  "checks": {
    "environment": "pass",
    "python_unit_tests": "pass",
    "headless_smoke": "pass",
    "golden_invariants": "pass",
    "line_directive_ignored_behavior": "pass",
    "goto_internal_empty_label_behavior": "pass",
    "determinism": "pass",
    "exact_snapshots": "pass" if snapshot_count else "not_initialized"
  },
  "golden_snapshot_count": snapshot_count,
  "note": "Exact golden snapshots are enforced whenever tests/joern/golden/joern_base_golden/snapshots contains JSON snapshots."
}
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

echo "All qualification checks: PASS"
echo "Report: ${ROOT}/artifacts/qualification_report.json"
