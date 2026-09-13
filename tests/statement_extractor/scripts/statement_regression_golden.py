from __future__ import annotations

from pathlib import Path

from statement_validation import run_golden_workflow
from statement_regression_fixture_suite import (
    FIXTURES, REGRESSION_CASES, run_regression_suite,
)

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parents[2]
SUITE_NAME = "statement_extractor_regression_golden"
GOLDEN_ROOT = ROOT / "tests/statement_extractor/golden" / SUITE_NAME


def main() -> None:
    run_golden_workflow(
        run_suite=run_regression_suite,
        golden_root=GOLDEN_ROOT,
        cases_path=REGRESSION_CASES,
        fixtures=FIXTURES,
        suite_name=SUITE_NAME,
    )


if __name__ == "__main__":
    main()
