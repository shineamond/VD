from __future__ import annotations

"""Freeze auditable TRAIN/VALID/TEST evaluation IDs without modifying protocol pools."""

import argparse
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.dedup.evaluation_cohort_core import build_source_evaluation_cohort


def main() -> None:
    parser = argparse.ArgumentParser(description="Immutable source-only evaluation cohort")
    parser.add_argument("--dataset", choices=("primevul", "diversevul"), required=True)
    parser.add_argument("--hard-dir", required=True, type=Path)
    parser.add_argument("--families-dir", required=True, type=Path)
    parser.add_argument("--protocol-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    for key in (
        "test-total", "test-cross-split-family", "test-mixed-label",
        "test-official-pairs", "valid-families", "test-families",
    ):
        parser.add_argument(f"--expect-{key}", type=int)
    args = parser.parse_args()

    if args.dataset == "primevul":
        from pipeline.dedup.build_primevul_hard_equivalence import POLICY
    else:
        from pipeline.dedup.build_diversevul_hard_equivalence import POLICY

    expectations = {
        key.removeprefix("expect_"): value
        for key, value in vars(args).items()
        if key.startswith("expect_") and value is not None
    }
    build_source_evaluation_cohort(
        POLICY,
        hard_dir=args.hard_dir,
        families_dir=args.families_dir,
        protocol_dir=args.protocol_dir,
        output_dir=args.output_dir,
        expectations=expectations,
    )


if __name__ == "__main__":
    main()
