#!/usr/bin/env bash
set -euo pipefail
# shellcheck disable=SC1091
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/common.sh"

require_executable "$JOERN"
require_executable "$JOERN_PARSE"

run_dir="$(new_run_dir smoke)"
src_dir="${run_dir}/src"
mkdir -p "$src_dir"
cp "${ROOT}/tests/joern/smoke/smoke_add.c" "$src_dir/"
cat > "${run_dir}/cases.tsv" <<'EOF'
golden_smoke	c	smoke_add.c	golden_smoke_add
EOF

parse_cpg "$src_dir" "${run_dir}/cpg.bin"
extract_cases "${run_dir}/cpg.bin" "${run_dir}/cases.tsv" c "${run_dir}/raw" "${run_dir}/isolate"
canonicalize "${run_dir}/raw" "${run_dir}/canonical"

python3 - "${run_dir}/canonical/golden_smoke" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
meta = json.loads((p / "metadata.json").read_text())
assert meta["method_name"] == "golden_smoke_add", meta
assert meta["method_filename"] == "smoke_add.c", meta
for name in ("ast", "cfg", "cpg14"):
    graph = json.loads((p / f"{name}.json").read_text())
    assert graph["nodes"], name
print("Headless smoke assertions: PASS")
PY

capture_toolchain "${run_dir}/toolchain.json"
echo "Headless smoke: PASS"
echo "Artifacts: ${run_dir}"
