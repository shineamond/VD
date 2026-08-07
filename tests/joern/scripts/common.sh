#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd -- "${SCRIPT_DIR}/../../.." && pwd -P)"

if [[ -f "${ROOT}/config/toolchain.env" ]]; then
  # shellcheck disable=SC1091
  source "${ROOT}/config/toolchain.env"
fi

: "${JOERN_HOME:?Set JOERN_HOME or create config/toolchain.env from the example}"
JOERN_HOME="$(cd -- "${JOERN_HOME}" && pwd -P)"
JOERN="${JOERN_HOME}/joern"
JOERN_PARSE="${JOERN_HOME}/joern-parse"
EXTRACT_SC="${ROOT}/pipeline/joern/extract_golden.sc"
CASES_TSV="${ROOT}/tests/joern/cases.tsv"
INVARIANTS="${ROOT}/tests/joern/invariants.json"
GOLDEN_ROOT="${ROOT}/tests/joern/golden/joern_base_golden"
GOLDEN_SNAPSHOTS="${GOLDEN_ROOT}/snapshots"
GOLDEN_MANIFEST="${GOLDEN_ROOT}/manifest.json"
ARTIFACTS="${ROOT}/artifacts"

JOERN_PARSE_JVM_ARGS="${JOERN_PARSE_JVM_ARGS:--J-Xmx4G}"
JOERN_SCRIPT_JVM_ARGS="${JOERN_SCRIPT_JVM_ARGS:--J-Xmx4G}"

export LC_ALL=C
export LANG=C
export TZ=UTC

require_file() {
  local path="$1"
  [[ -f "$path" ]] || { echo "Missing file: $path" >&2; exit 1; }
}

require_executable() {
  local path="$1"
  [[ -x "$path" ]] || { echo "Missing executable: $path" >&2; exit 1; }
}

new_run_dir() {
  local category="$1"
  local stamp
  stamp="$(date -u +%Y%m%dT%H%M%SZ)-$$-${RANDOM}"
  local dir="${ARTIFACTS}/${category}/${stamp}"
  mkdir -p "$dir"
  printf '%s\n' "$dir"
}

parse_cpg() {
  local src_dir="$1"
  local cpg_path="$2"
  mkdir -p "$(dirname -- "$cpg_path")"
  "$JOERN_PARSE" $JOERN_PARSE_JVM_ARGS \
    "$src_dir" \
    --language C \
    -o "$cpg_path"
  [[ -s "$cpg_path" ]] || { echo "CPG is empty: $cpg_path" >&2; exit 1; }
}

extract_cases() {
  local cpg_path="$1"
  local cases_tsv="$2"
  local language="$3"
  local raw_out="$4"
  local isolate_root="$5"

  local scratch="${isolate_root}/scratch"
  local home="${isolate_root}/home"
  local tmp="${isolate_root}/tmp"
  local workspace="${isolate_root}/workspace"
  mkdir -p "$scratch" "$home" "$tmp" "$workspace" "$raw_out"

  (
    cd "$scratch"
    HOME="$home" TMPDIR="$tmp" \
      "$JOERN" $JOERN_SCRIPT_JVM_ARGS \
        --script "$EXTRACT_SC" \
        --param "cpgPath=$(realpath "$cpg_path")" \
        --param "casesTsv=$(realpath "$cases_tsv")" \
        --param "outDir=$(realpath "$raw_out")" \
        --param "workspaceDir=$(realpath "$workspace")" \
        --param "language=$language"
  )
}

canonicalize() {
  local raw_out="$1"
  local canonical_out="$2"
  python3 "${SCRIPT_DIR}/canonicalize.py" --raw "$raw_out" --out "$canonical_out"
}

validate_canonical() {
  local canonical_out="$1"
  python3 "${SCRIPT_DIR}/validate.py" \
    --canonical "$canonical_out" \
    --invariants "$INVARIANTS" \
    --expected "$GOLDEN_SNAPSHOTS"
}

compare_canonical() {
  python3 "${SCRIPT_DIR}/compare_runs.py" "$@"
}

capture_toolchain() {
  local out="$1"
  mkdir -p "$(dirname -- "$out")"
  ROOT_FOR_CAPTURE="$ROOT" JOERN_HOME_FOR_CAPTURE="$JOERN_HOME" python3 - "$out" <<'PY'
import json, os, platform, subprocess, sys
from pathlib import Path

def command(args):
    proc = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    return {"command": args, "returncode": proc.returncode, "output": proc.stdout.strip()}

out = Path(sys.argv[1])
joern_home = os.environ["JOERN_HOME_FOR_CAPTURE"]
data = {
    "schema_version": 1,
    "platform": platform.platform(),
    "machine": platform.machine(),
    "java": command(["java", "-version"]),
    "javac": command(["javac", "-version"]),
    "joern": command([str(Path(joern_home) / "joern"), "--help"]),
    "joern_parse_help": command([str(Path(joern_home) / "joern-parse"), "--help"]),
}
out.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
}
