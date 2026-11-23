from __future__ import annotations
import argparse
import sys
from pathlib import Path
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from pipeline.dedup.build_diversevul_hard_equivalence import POLICY
from pipeline.dedup.near_clone_exact_core import freeze_source_relations


def build(*, exact_dir: Path, output_dir: Path, k: int, threshold: float) -> None:
    freeze_source_relations(POLICY, exact_dir=exact_dir, output_dir=output_dir,
                            k=k, threshold=threshold)


def main() -> None:
    parser = argparse.ArgumentParser(description="diversevul source-only near_relations")
    parser.add_argument("--exact-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--k", type=int, choices=(5, 7, 9), required=True)
    parser.add_argument("--threshold", type=float, choices=(0.90, 0.925, 0.95, 0.975), required=True)
    args = parser.parse_args()
    build(exact_dir=args.exact_dir, output_dir=args.output_dir,
          k=args.k, threshold=args.threshold)


if __name__ == "__main__":
    main()
