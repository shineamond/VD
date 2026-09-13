from __future__ import annotations

from pathlib import Path

from statement_base_fixture_suite import BASE_CASES, FIXTURES, run_base_suite
from statement_validation import run_golden_workflow

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parents[2]
SUITE_NAME = "statement_extractor_base_golden"
GOLDEN_ROOT = ROOT / "tests/statement_extractor/golden" / SUITE_NAME


def main() -> None:
    run_golden_workflow(
        run_suite=run_base_suite,
        golden_root=GOLDEN_ROOT,
        cases_path=BASE_CASES,
        fixtures=FIXTURES,
        suite_name=SUITE_NAME,
    )


if __name__ == "__main__":
    main()
