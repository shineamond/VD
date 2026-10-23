"""MegaVul near-clone KMV signature audit on the frozen post-cap universe."""

from __future__ import annotations

import argparse
from functools import partial
import json
from pathlib import Path

if __package__ in (None, ""):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import iter_jsonl
from pipeline.dedup import (
    megavul_near_clone_common as common,
    near_clone_signatures_core as core,
)

ARTIFACT = common.SIGNATURE_ARTIFACT
MAX_WORKERS = 4


def build(
    *, effective_dir: Path, audit_dir: Path, resource_policy_dir: Path,
    hard_equivalence_dir: Path, family_dir: Path, canonical_root: Path,
    output_dir: Path, workers: int,
) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)
    if not 1 <= workers <= MAX_WORKERS:
        raise ValueError("MegaVul signature workers must be 1..4")
    core.build_signature_audit(
        effective_dir=effective_dir,
        resource_policy_dir=resource_policy_dir,
        hard_equivalence_dir=hard_equivalence_dir,
        family_dir=family_dir,
        canonical_root=canonical_root,
        output_dir=output_dir,
        workers=workers,
        artifact=ARTIFACT,
        expected_cap=common.CAP_ARTIFACT,
        expected_hard=common.HARD_ARTIFACT,
        expected_family=common.G1_ARTIFACT,
        canonical_loader=common.canonical_paths,
        shingle_person=common.SHINGLE_PERSON,
        producer_path=Path(__file__),
        input_loader=partial(
            common.load_inputs, audit_dir=audit_dir, canonical_root=canonical_root
        ),
    )


def verify_existing(
    *, effective_dir: Path, audit_dir: Path, resource_policy_dir: Path,
    hard_equivalence_dir: Path, family_dir: Path, canonical_root: Path,
    output_dir: Path,
) -> None:
    closed, _, inputs, _, authority = common.load_inputs(
        effective_dir=effective_dir, audit_dir=audit_dir,
        resource_policy_dir=resource_policy_dir,
        hard_dir=hard_equivalence_dir, family_dir=family_dir,
        expected_cap=common.CAP_ARTIFACT,
        expected_hard=common.HARD_ARTIFACT,
        expected_family=common.G1_ARTIFACT,
        canonical_root=canonical_root,
    )
    _, canonical_hashes = common.canonical_paths(canonical_root)
    if (
        canonical_hashes["adapter_manifest_sha256"]
        != authority["adapter_manifest_sha256"]
        or canonical_hashes["classification_sha256"]
        != authority["classification_sha256"]
    ):
        raise ValueError("MegaVul signature canonical identity mismatch")
    inputs["canonical"] = canonical_hashes
    core.verify_signature_artifact(
        output_dir, artifact=ARTIFACT, inputs=inputs,
        closed_count=len(closed),
    )
    summary = json.loads((output_dir / "summary.json").read_text())
    g1_summary = json.loads((family_dir / "summary.json").read_text())
    if (
        "official_pair_edges" in summary.get("reference_sets", {})
        or summary.get("reference_sets", {}).get(
            "candidate_before_after_pair", {}
        ).get("pairs") != g1_summary["candidate_pairs"]["eligible_pair_edges"]
        or any(
            row.get("shingle_size") not in (3, 5, 7)
            for row in iter_jsonl(output_dir / "lsh_candidate_census.jsonl")
        )
    ):
        raise ValueError("MegaVul candidate-only signature recall mismatch")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--effective-dir", type=Path, required=True)
    parser.add_argument("--audit-dir", type=Path, required=True)
    parser.add_argument("--resource-policy-dir", type=Path, required=True)
    parser.add_argument("--hard-equivalence-dir", type=Path, required=True)
    parser.add_argument("--family-dir", type=Path, required=True)
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    kwargs = {
        key: getattr(args, key) for key in (
            "effective_dir", "audit_dir", "resource_policy_dir",
            "hard_equivalence_dir", "family_dir", "canonical_root", "output_dir"
        )
    }
    if args.check_existing:
        verify_existing(**kwargs)
    else:
        build(**kwargs, workers=args.workers)


if __name__ == "__main__":
    main()
