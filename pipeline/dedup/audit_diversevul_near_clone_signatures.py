from __future__ import annotations
import argparse
import sys
from pathlib import Path
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from pipeline.dedup.build_diversevul_hard_equivalence import POLICY
from pipeline.dedup.near_clone_signatures_core import build_source_signatures


def build(*, canonical_root: Path, hard_dir: Path, output_dir: Path) -> None:
    build_source_signatures(POLICY, canonical_root=canonical_root, hard_dir=hard_dir, output_dir=output_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="diversevul source-only signatures")
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--hard-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(canonical_root=args.canonical_root, hard_dir=args.hard_dir, output_dir=args.output_dir)


if __name__ == "__main__":
    main()
