from __future__ import annotations

import argparse
from pathlib import Path

if __package__ in (None, ""):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.dedup import near_clone_signatures_core as core
from pipeline.dedup.diversevul_dedup_common import (
    canonical_classification_paths as _canonical_paths,
)
from pipeline.dedup.near_clone_signatures_core import SIGNATURE_POLICY

ARTIFACT = {"name": "diversevul_near_clone_signature_audit", "version": 4}
SHINGLE_PERSON = b"DVNCLONEv1"
_REQUIRED_CAP = {"name": "diversevul_common_resource_policy", "version": 3}
_REQUIRED_HARD = {"name": "diversevul_hard_equivalence", "version": 4}
_REQUIRED_FAMILY = {"name": "diversevul_function_family_relations", "version": 4}


def build(
    *,
    effective_dir: Path,
    resource_policy_dir: Path,
    hard_equivalence_dir: Path,
    family_dir: Path,
    canonical_root: Path,
    output_dir: Path,
    workers: int,
) -> None:
    core.build_signature_audit(
        effective_dir=effective_dir,
        resource_policy_dir=resource_policy_dir,
        hard_equivalence_dir=hard_equivalence_dir,
        family_dir=family_dir,
        canonical_root=canonical_root,
        output_dir=output_dir,
        workers=workers,
        artifact=ARTIFACT,
        expected_cap=_REQUIRED_CAP,
        expected_hard=_REQUIRED_HARD,
        expected_family=_REQUIRED_FAMILY,
        canonical_loader=_canonical_paths,
        shingle_person=SHINGLE_PERSON,
        producer_path=Path(__file__),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--effective-dir", type=Path, required=True)
    parser.add_argument("--resource-policy-dir", type=Path, required=True)
    parser.add_argument("--hard-equivalence-dir", type=Path, required=True)
    parser.add_argument("--family-dir", type=Path, required=True)
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=1)
    args = parser.parse_args()
    build(
        effective_dir=args.effective_dir.resolve(),
        resource_policy_dir=args.resource_policy_dir.resolve(),
        hard_equivalence_dir=args.hard_equivalence_dir.resolve(),
        family_dir=args.family_dir.resolve(),
        canonical_root=args.canonical_root.resolve(),
        output_dir=args.output_dir.resolve(),
        workers=args.workers,
    )


if __name__ == "__main__":
    main()
