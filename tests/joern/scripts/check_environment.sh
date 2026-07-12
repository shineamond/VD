#!/usr/bin/env bash
set -euo pipefail
# shellcheck disable=SC1091
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/common.sh"

require_executable "$JOERN"
require_executable "$JOERN_PARSE"
require_file "$EXTRACT_SC"
require_file "$CASES_TSV"
require_file "$INVARIANTS"
command -v java >/dev/null
command -v javac >/dev/null
command -v python3 >/dev/null
command -v realpath >/dev/null

java_major="$(java -version 2>&1 | awk -F'[\".]' '/version/ {print $2; exit}')"
if [[ "$java_major" != "21" ]]; then
  echo "Expected Java 21, got:" >&2
  java -version >&2
  exit 1
fi

run_dir="$(new_run_dir environment)"
capture_toolchain "${run_dir}/toolchain.json"

echo "Environment check: PASS"
echo "Toolchain manifest: ${run_dir}/toolchain.json"
