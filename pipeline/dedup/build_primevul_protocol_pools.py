from __future__ import annotations
import argparse
import sys
from pathlib import Path
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from pipeline.dedup.build_primevul_hard_equivalence import POLICY
from pipeline.dedup.family_components_core import build_source_split, build_source_protocol


def build(*, hard_dir: Path, near_dir: Path, families_dir: Path,
          split_dir: Path, output_dir: Path) -> None:
    build_source_protocol(POLICY, hard_dir=hard_dir, near_dir=near_dir,
                          families_dir=families_dir, split_dir=split_dir, output_dir=output_dir)


def build_split(*, hard_dir: Path, families_dir: Path, output_dir: Path) -> None:
    build_source_split(POLICY, hard_dir=hard_dir, families_dir=families_dir,
                       output_dir=output_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="PrimeVul independent split/protocol publication")
    parser.add_argument("--hard-dir", type=Path, required=True)
    parser.add_argument("--near-dir", type=Path)
    parser.add_argument("--families-dir", type=Path, required=True)
    parser.add_argument("--split-dir", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--split-only", action="store_true")
    args = parser.parse_args()
    if args.split_only:
        build_split(hard_dir=args.hard_dir, families_dir=args.families_dir,
                    output_dir=args.output_dir)
    else:
        if args.near_dir is None or args.split_dir is None:
            parser.error("--near-dir and --split-dir are required for protocol publication")
        build(hard_dir=args.hard_dir, near_dir=args.near_dir,
              families_dir=args.families_dir, split_dir=args.split_dir,
              output_dir=args.output_dir)


if __name__ == "__main__":
    main()
