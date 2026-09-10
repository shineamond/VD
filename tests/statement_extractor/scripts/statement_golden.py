from __future__ import annotations

import argparse
from pathlib import Path

from statement_fixture_suite import FIXTURES, PROBE_CASES, run_fixture_suite
from statement_snapshots import check, promote

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parents[2]
GOLDEN_ROOT = ROOT / "tests/statement_extractor/golden/statement_extractor_golden"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--update", action="store_true")
    parser.add_argument("--candidate", type=Path)
    args = parser.parse_args()
    if args.update:
        if args.candidate is None:
            parser.error("--update requires --candidate from a successful statement-check")
        promote(args.candidate.resolve(), GOLDEN_ROOT, PROBE_CASES, FIXTURES)
        print("Statement golden updated")
        return

    if args.candidate is not None:
        parser.error("--candidate is only valid with --update")

    candidate = run_fixture_suite()
    check(candidate, GOLDEN_ROOT, PROBE_CASES, FIXTURES)
    print("Statement golden: PASS")
    print(f"CANDIDATE={candidate}")


if __name__ == "__main__":
    main()
