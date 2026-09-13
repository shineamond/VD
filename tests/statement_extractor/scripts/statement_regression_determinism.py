from __future__ import annotations

from statement_validation import run_determinism_check
from statement_regression_fixture_suite import run_regression_suite


def main() -> None:
    run_determinism_check(
        run_suite=run_regression_suite,
        artifact_slug="statement-regression-determinism",
    )


if __name__ == "__main__":
    main()
