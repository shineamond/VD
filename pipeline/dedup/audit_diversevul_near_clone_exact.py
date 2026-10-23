from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import iter_jsonl
from pipeline.dedup import near_clone_exact_core as core
from pipeline.dedup.audit_diversevul_near_clone_signatures import (
    ARTIFACT as SIGNATURE_ARTIFACT,
    SHINGLE_PERSON,
    _canonical_paths,
)

ARTIFACT = {"name": "diversevul_near_clone_exact_audit", "version": 5}
_REQUIRED_CAP = {"name": "diversevul_common_resource_policy", "version": 3}
_REQUIRED_HARD = {"name": "diversevul_hard_equivalence", "version": 4}
_REQUIRED_FAMILY = {"name": "diversevul_function_family_relations", "version": 4}
_PAIR_BITS = 18


def _join_canonical_diagnostics(
    canonical_paths: list[Path],
    sample_ids: set[str],
    samples: dict[str, dict[str, Any]],
) -> None:
    """Canonical label/split authority is diagnostic and post-scoring only."""
    metadata: dict[str, tuple[int, Any]] = {}
    for path in canonical_paths:
        for row in iter_jsonl(path):
            sample_id = row.get("id")
            if sample_id not in sample_ids:
                continue
            if sample_id in metadata:
                raise ValueError(f"duplicate canonical qualified sample: {sample_id}")
            label = row.get("label")
            if type(label) is not int or label not in (0, 1):
                raise ValueError(f"{sample_id}: invalid canonical label")
            metadata[sample_id] = (label, row.get("orig_split"))
    if set(metadata) != sample_ids:
        raise ValueError(
            "canonical qualified coverage mismatch: "
            f"missing={len(sample_ids - set(metadata))}"
        )
    for sample_id, (label, split) in metadata.items():
        samples[sample_id]["label"] = label
        samples[sample_id]["orig_split"] = split


def build(
    *,
    effective_dir: Path,
    resource_policy_dir: Path,
    hard_equivalence_dir: Path,
    family_dir: Path,
    signature_dir: Path,
    canonical_root: Path,
    output_dir: Path,
    workers: int,
) -> None:
    core.build_exact_audit(
        effective_dir=effective_dir,
        resource_policy_dir=resource_policy_dir,
        hard_equivalence_dir=hard_equivalence_dir,
        family_dir=family_dir,
        signature_dir=signature_dir,
        canonical_root=canonical_root,
        output_dir=output_dir,
        workers=workers,
        artifact=ARTIFACT,
        signature_artifact=SIGNATURE_ARTIFACT,
        expected_cap=_REQUIRED_CAP,
        expected_hard=_REQUIRED_HARD,
        expected_family=_REQUIRED_FAMILY,
        canonical_loader=_canonical_paths,
        shingle_person=SHINGLE_PERSON,
        pair_bits=_PAIR_BITS,
        producer_path=Path(__file__),
        diagnostic_join=_join_canonical_diagnostics,
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--effective-dir", type=Path, required=True)
    parser.add_argument("--resource-policy-dir", type=Path, required=True)
    parser.add_argument("--hard-equivalence-dir", type=Path, required=True)
    parser.add_argument("--family-dir", type=Path, required=True)
    parser.add_argument("--signature-dir", type=Path, required=True)
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=1)
    args = parser.parse_args()
    build(
        effective_dir=args.effective_dir.resolve(),
        resource_policy_dir=args.resource_policy_dir.resolve(),
        hard_equivalence_dir=args.hard_equivalence_dir.resolve(),
        family_dir=args.family_dir.resolve(),
        signature_dir=args.signature_dir.resolve(),
        canonical_root=args.canonical_root.resolve(),
        output_dir=args.output_dir.resolve(),
        workers=args.workers,
    )


if __name__ == "__main__":
    main()
