from __future__ import annotations
import argparse
import sys
from pathlib import Path
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from pipeline.dedup.build_diversevul_hard_equivalence import POLICY
from pipeline.dedup.near_clone_exact_core import build_source_exact


def build(*, canonical_root: Path, hard_dir: Path, signatures_dir: Path, output_dir: Path, workers: int) -> None:
    build_source_exact(POLICY, canonical_root=canonical_root, hard_dir=hard_dir, signatures_dir=signatures_dir, output_dir=output_dir, workers=workers)


def main() -> None:
    parser = argparse.ArgumentParser(description="diversevul source-only near_exact")
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--hard-dir", type=Path, required=True)
    parser.add_argument("--signatures-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=1)
    args = parser.parse_args()
    build(canonical_root=args.canonical_root, hard_dir=args.hard_dir, signatures_dir=args.signatures_dir, output_dir=args.output_dir, workers=args.workers)


if __name__ == "__main__":
    main()
