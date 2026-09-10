from __future__ import annotations

import argparse
from pathlib import Path

from golden_manifest import check_manifest
from joern_fixture_suite import run_fixture_suite
from joern_snapshots import promote
from runtime import validate_canonical


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--update", action="store_true")
    parser.add_argument("--candidate", type=Path)
    args = parser.parse_args()

    if args.update:
        if args.candidate is None:
            parser.error("--update requires --candidate from a successful joern-check")
        promote(args.candidate)
        print("Joern golden updated")
        return

    if args.candidate is not None:
        parser.error("--candidate is only valid with --update")
    check_manifest()
    candidate = run_fixture_suite()
    validate_canonical(candidate, exact_snapshots=True)
    print("Joern golden: PASS")
    print(f"CANDIDATE={candidate}")


if __name__ == "__main__":
    main()
