from __future__ import annotations

import shutil
from runtime import (
    CASES_TSV, ROOT,
    canonicalize, capture_toolchain, compare_canonical, extract_cases, new_run_dir, parse_cpg
)


def main() -> None:
    run_dir = new_run_dir("determinism")

    parse_cpg(ROOT / "tests/joern/fixtures/c", run_dir / "same-cpg.bin")
    for i in range(1, 4):
        base = run_dir / f"same-cpg-{i}"
        extract_cases(run_dir / "same-cpg.bin", CASES_TSV, "c", base / "raw", base / "isolate")
        canonicalize(base / "raw", base / "canonical")
    compare_canonical(run_dir / "same-cpg-1/canonical", run_dir / "same-cpg-2/canonical")
    compare_canonical(run_dir / "same-cpg-1/canonical", run_dir / "same-cpg-3/canonical")

    for i in range(1, 4):
        base = run_dir / f"reparse-{i}"
        parse_cpg(ROOT / "tests/joern/fixtures/c", base / "cpg.bin")
        extract_cases(base / "cpg.bin", CASES_TSV, "c", base / "raw", base / "isolate")
        canonicalize(base / "raw", base / "canonical")
    compare_canonical(run_dir / "reparse-1/canonical", run_dir / "reparse-2/canonical")
    compare_canonical(run_dir / "reparse-1/canonical", run_dir / "reparse-3/canonical")

    for root_name in ("path-a", "path-b-with-a-very-different-root"):
        base = run_dir / root_name
        src = base / "source"
        src.mkdir(parents=True)
        shutil.copy2(ROOT / "tests/joern/fixtures/c/g02_if_else.c", src / "g02_if_else.c")
        cases = base / "cases.tsv"
        cases.write_text("g02_if_else\tc\tg02_if_else.c\tgolden_if_else\n", encoding="utf-8")
        parse_cpg(src, base / "cpg.bin")
        extract_cases(base / "cpg.bin", cases, "c", base / "raw", base / "isolate")
        canonicalize(base / "raw", base / "canonical")
    compare_canonical(run_dir / "path-a/canonical", run_dir / "path-b-with-a-very-different-root/canonical")

    alone_src = run_dir / "chunk-alone/src"
    mixed_src = run_dir / "chunk-mixed/src"
    alone_src.mkdir(parents=True)
    mixed_src.mkdir(parents=True)
    shutil.copy2(ROOT / "tests/joern/invariance/chunk/target/target.c", alone_src / "target.c")
    shutil.copy2(ROOT / "tests/joern/invariance/chunk/target/target.c", mixed_src / "target.c")
    shutil.copy2(ROOT / "tests/joern/invariance/chunk/distractor/distractor.c", mixed_src / "distractor.c")
    cases = run_dir / "chunk-cases.tsv"
    cases.write_text("golden_chunk_target\tc\ttarget.c\tgolden_chunk_target\n", encoding="utf-8")
    for mode in ("alone", "mixed"):
        base = run_dir / f"chunk-{mode}"
        parse_cpg(base / "src", base / "cpg.bin")
        extract_cases(base / "cpg.bin", cases, "c", base / "raw", base / "isolate")
        canonicalize(base / "raw", base / "canonical")
    compare_canonical(run_dir / "chunk-alone/canonical", run_dir / "chunk-mixed/canonical",
        "--sample", "golden_chunk_target", "--representations", "metadata,ast,cfg")
    proc = compare_canonical(run_dir / "chunk-alone/canonical", run_dir / "chunk-mixed/canonical",
        "--sample", "golden_chunk_target", "--representations", "cpg14", quiet=True, check=False)
    status = "identical" if proc.returncode == 0 else "different: exclude chunk-dependent CPG14 edges from production representation"
    (run_dir / "chunk_cpg14_status.txt").write_text(status + "\n", encoding="utf-8")
    capture_toolchain(run_dir / "toolchain.json")
    print("Determinism suite: PASS")
    print(f"Artifacts: {run_dir}")
    print(f"Chunk CPG14 status: {status}")


if __name__ == "__main__":
    main()
