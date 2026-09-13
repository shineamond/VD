from __future__ import annotations

import argparse
from pathlib import Path
from typing import Callable

from statement_snapshots import check, compare, promote

SuiteRunner = Callable[[Path | None], Path]


def run_golden_workflow(
    *, run_suite: SuiteRunner, golden_root: Path,
    cases_path: Path, fixtures: Path, suite_name: str,
) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--update", action="store_true")
    parser.add_argument("--candidate", type=Path)
    args = parser.parse_args()
    if args.update:
        if args.candidate is None:
            parser.error("--update requires --candidate from a successful check")
        promote(
            args.candidate.resolve(), golden_root, cases_path,
            fixtures, suite_name,
        )
        print(f"Statement golden updated: {suite_name}")
        return
    if args.candidate is not None:
        parser.error("--candidate is only valid with --update")
    candidate = run_suite(None)
    check(candidate, golden_root, cases_path, fixtures, suite_name)
    print(f"Statement golden: PASS ({suite_name})")
    print(f"CANDIDATE={candidate}")


def run_determinism_check(*, run_suite: SuiteRunner, artifact_slug: str) -> None:
    from statement_fixture_runner import ROOT
    import sys
    sys.path.insert(0, str(ROOT / "tests/joern/scripts"))
    from runtime import new_run_dir

    run_dir = new_run_dir(artifact_slug)
    first = run_suite(run_dir / "run-1")
    second = run_suite(run_dir / "run-2")
    compare(first, second)
    print("Statement determinism: PASS")
    print(f"Artifacts: {run_dir}")
