from __future__ import annotations

from pathlib import Path

from runtime import (
    CASES_TSV,
    ROOT,
    canonicalize,
    capture_toolchain,
    extract_cases,
    new_run_dir,
    parse_cpg,
    validate_canonical,
)


def run_fixture_suite(run_dir: Path | None = None) -> Path:
    run_dir = run_dir.resolve() if run_dir else new_run_dir("joern-fixture-suite")
    cpg = run_dir / "cpg"
    raw = run_dir / "raw"
    canonical = run_dir / "canonical"
    for path in (cpg, raw, canonical):
        path.mkdir(parents=True, exist_ok=True)
    parse_cpg(ROOT / "tests/joern/fixtures/c", cpg / "c.bin")
    parse_cpg(ROOT / "tests/joern/fixtures/cpp", cpg / "cpp.bin")
    extract_cases(cpg / "c.bin", CASES_TSV, "c", raw, run_dir / "isolate-c")
    extract_cases(cpg / "cpp.bin", CASES_TSV, "cpp", raw, run_dir / "isolate-cpp")
    canonicalize(raw, canonical)
    validate_canonical(canonical, exact_snapshots=False)
    capture_toolchain(run_dir / "toolchain.json")
    print("Joern fixture suite: PASS")
    print(f"Artifacts: {run_dir}")
    print(f"CANDIDATE={canonical}")
    return canonical


def main() -> None:
    run_fixture_suite()


if __name__ == "__main__":
    main()
