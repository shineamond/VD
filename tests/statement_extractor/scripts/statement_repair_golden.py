"""Review/pin the separate semantic-repair golden, never update implicitly."""
from __future__ import annotations

from pathlib import Path

from statement_repair_fixture_suite import CASES, FIXTURES, run_repair_suite
from statement_validation import run_golden_workflow

ROOT = Path(__file__).resolve().parents[3]
SUITE_NAME = "statement_extractor_repair_golden"
GOLDEN_ROOT = ROOT / "tests/statement_extractor/golden" / SUITE_NAME


def main() -> None:
    run_golden_workflow(
        run_suite=run_repair_suite,
        golden_root=GOLDEN_ROOT,
        cases_path=CASES,
        fixtures=FIXTURES,
        suite_name=SUITE_NAME,
    )


if __name__ == "__main__":
    main()
