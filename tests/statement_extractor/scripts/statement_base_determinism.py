from __future__ import annotations

from statement_base_fixture_suite import run_base_suite
from statement_validation import run_determinism_check


def main() -> None:
    run_determinism_check(
        run_suite=run_base_suite,
        artifact_slug="statement-base-determinism",
    )


if __name__ == "__main__":
    main()
