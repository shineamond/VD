#!/usr/bin/env bash
set -euo pipefail
# shellcheck disable=SC1091
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/common.sh"

run_dir="$(new_run_dir determinism)"
mkdir -p "$run_dir"

# A. Same CPG, three fresh headless JVM/workspaces.
parse_cpg "${ROOT}/tests/joern/fixtures/c" "${run_dir}/same-cpg.bin"
for i in 1 2 3; do
  extract_cases "${run_dir}/same-cpg.bin" "$CASES_TSV" c \
    "${run_dir}/same-cpg-${i}/raw" "${run_dir}/same-cpg-${i}/isolate"
  canonicalize "${run_dir}/same-cpg-${i}/raw" "${run_dir}/same-cpg-${i}/canonical"
done
compare_canonical "${run_dir}/same-cpg-1/canonical" "${run_dir}/same-cpg-2/canonical"
compare_canonical "${run_dir}/same-cpg-1/canonical" "${run_dir}/same-cpg-3/canonical"

# B. Three complete parse+extract runs.
for i in 1 2 3; do
  parse_cpg "${ROOT}/tests/joern/fixtures/c" "${run_dir}/reparse-${i}/cpg.bin"
  extract_cases "${run_dir}/reparse-${i}/cpg.bin" "$CASES_TSV" c \
    "${run_dir}/reparse-${i}/raw" "${run_dir}/reparse-${i}/isolate"
  canonicalize "${run_dir}/reparse-${i}/raw" "${run_dir}/reparse-${i}/canonical"
done
compare_canonical "${run_dir}/reparse-1/canonical" "${run_dir}/reparse-2/canonical"
compare_canonical "${run_dir}/reparse-1/canonical" "${run_dir}/reparse-3/canonical"

# C. Absolute-path invariance for one representative source.
for root_name in path-a path-b-with-a-very-different-root; do
  src="${run_dir}/${root_name}/source"
  mkdir -p "$src"
  cp "${ROOT}/tests/joern/fixtures/c/g02_if_else.c" "$src/"
  cat > "${run_dir}/${root_name}/cases.tsv" <<'EOF'
g02_if_else	c	g02_if_else.c	golden_if_else
EOF
  parse_cpg "$src" "${run_dir}/${root_name}/cpg.bin"
  extract_cases "${run_dir}/${root_name}/cpg.bin" "${run_dir}/${root_name}/cases.tsv" c \
    "${run_dir}/${root_name}/raw" "${run_dir}/${root_name}/isolate"
  canonicalize "${run_dir}/${root_name}/raw" "${run_dir}/${root_name}/canonical"
done
compare_canonical "${run_dir}/path-a/canonical" "${run_dir}/path-b-with-a-very-different-root/canonical"

# D. Chunk composition: target alone vs target + a definition of helper.
alone_src="${run_dir}/chunk-alone/src"
mixed_src="${run_dir}/chunk-mixed/src"
mkdir -p "$alone_src" "$mixed_src"
cp "${ROOT}/tests/joern/invariance/chunk/target/target.c" "$alone_src/"
cp "${ROOT}/tests/joern/invariance/chunk/target/target.c" "$mixed_src/"
cp "${ROOT}/tests/joern/invariance/chunk/distractor/distractor.c" "$mixed_src/"
cat > "${run_dir}/chunk-cases.tsv" <<'EOF'
golden_chunk_target	c	target.c	golden_chunk_target
EOF

for mode in alone mixed; do
  src_var="${run_dir}/chunk-${mode}/src"
  parse_cpg "$src_var" "${run_dir}/chunk-${mode}/cpg.bin"
  extract_cases "${run_dir}/chunk-${mode}/cpg.bin" "${run_dir}/chunk-cases.tsv" c \
    "${run_dir}/chunk-${mode}/raw" "${run_dir}/chunk-${mode}/isolate"
  canonicalize "${run_dir}/chunk-${mode}/raw" "${run_dir}/chunk-${mode}/canonical"
done

# D13 contract for method-local representations: AST and CFG must remain unchanged.
compare_canonical \
  "${run_dir}/chunk-alone/canonical" \
  "${run_dir}/chunk-mixed/canonical" \
  --sample golden_chunk_target \
  --representations metadata,ast,cfg

# CPG14 may differ because of call-graph or cross-file resolution. Record an audit result instead of failing the suite.
if compare_canonical \
  "${run_dir}/chunk-alone/canonical" \
  "${run_dir}/chunk-mixed/canonical" \
  --sample golden_chunk_target \
  --representations cpg14 >/dev/null 2>&1; then
  printf '%s\n' 'identical' > "${run_dir}/chunk_cpg14_status.txt"
else
  printf '%s\n' 'different: exclude chunk-dependent CPG14 edges from production representation' \
    > "${run_dir}/chunk_cpg14_status.txt"
fi

capture_toolchain "${run_dir}/toolchain.json"
echo "Determinism suite: PASS"
echo "Artifacts: ${run_dir}"
echo "Chunk CPG14 status: $(cat "${run_dir}/chunk_cpg14_status.txt")"
