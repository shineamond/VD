"""MegaVul exact-Jaccard near-clone audit, unfrozen threshold evidence."""

from __future__ import annotations

import argparse
import json
from functools import partial
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import iter_jsonl, sha256_file
from pipeline.dedup import (
    megavul_near_clone_common as common,
    near_clone_exact_core as core,
    near_clone_signatures_core as signatures,
)

ARTIFACT = common.EXACT_ARTIFACT
PAIR_BITS = 18
MAX_WORKERS = 4
DEFAULT_MAX_BUCKET_PAIR_OCCURRENCES = 12_000_000


def _join_diagnostics(
    paths: list[Path], sample_ids: set[str],
    samples: dict[str, dict[str, Any]],
) -> None:
    """Historical labels join only after scoring; no endpoint pair authority."""
    labels: dict[str, int] = {}
    for path in paths:
        for row in iter_jsonl(path):
            sid = row.get("id")
            if sid not in sample_ids:
                continue
            if sid in labels or type(row.get("label")) is not int:
                raise ValueError(f"MegaVul exact canonical label ambiguity: {sid}")
            label = row["label"]
            if label not in (0, 1) or row.get("orig_split") is not None:
                raise ValueError(f"MegaVul exact canonical metadata invalid: {sid}")
            labels[sid] = label
    if set(labels) != sample_ids:
        raise ValueError("MegaVul exact canonical label coverage mismatch")
    for sid, label in labels.items():
        if samples[sid]["label"] is not None or samples[sid]["orig_split"] is not None:
            raise ValueError("MegaVul exact J4 historical label leakage")
        samples[sid]["label"] = label


def _preflight(signature_dir: Path, limit: int) -> None:
    summary = json.loads((signature_dir / "summary.json").read_text())
    if summary.get("artifact") != common.SIGNATURE_ARTIFACT:
        raise ValueError("unexpected MegaVul signature artifact")
    census = [
        row for row in iter_jsonl(signature_dir / "lsh_candidate_census.jsonl")
        if row.get("shingle_size") == 7
    ]
    if len(census) != 1:
        raise ValueError("MegaVul k7 signature census missing")
    upper = census[0].get(
        "pair_expansion_upper_bound_before_shared-count_dedup"
    )
    if type(upper) is not int or upper < 0 or upper > limit:
        raise ValueError(
            f"MegaVul KMV pair expansion {upper} exceeds budget {limit}; "
            "review signature audit before exact scoring"
        )


def build(
    *, effective_dir: Path, audit_dir: Path, resource_policy_dir: Path,
    hard_equivalence_dir: Path, family_dir: Path, signature_dir: Path,
    canonical_root: Path, output_dir: Path, workers: int,
    max_bucket_pairs: int = DEFAULT_MAX_BUCKET_PAIR_OCCURRENCES,
) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)
    if not 1 <= workers <= MAX_WORKERS:
        raise ValueError("MegaVul exact workers must be 1..4")
    _preflight(signature_dir, max_bucket_pairs)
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
        signature_artifact=common.SIGNATURE_ARTIFACT,
        expected_cap=common.CAP_ARTIFACT,
        expected_hard=common.HARD_ARTIFACT,
        expected_family=common.G1_ARTIFACT,
        canonical_loader=common.canonical_paths,
        shingle_person=common.SHINGLE_PERSON,
        pair_bits=PAIR_BITS,
        producer_path=Path(__file__),
        diagnostic_join=_join_diagnostics,
        input_loader=partial(
            common.load_inputs, audit_dir=audit_dir, canonical_root=canonical_root
        ),
    )


def verify_existing(
    *, effective_dir: Path, audit_dir: Path, resource_policy_dir: Path,
    hard_equivalence_dir: Path, family_dir: Path, signature_dir: Path,
    canonical_root: Path, output_dir: Path,
) -> None:
    closed, _, upstream, _, authority = common.load_inputs(
        effective_dir=effective_dir, resource_policy_dir=resource_policy_dir,
        hard_dir=hard_equivalence_dir, family_dir=family_dir,
        expected_cap=common.CAP_ARTIFACT,
        expected_hard=common.HARD_ARTIFACT,
        expected_family=common.G1_ARTIFACT,
        audit_dir=audit_dir, canonical_root=canonical_root,
    )
    canonical_paths, hashes = common.canonical_paths(canonical_root)
    del canonical_paths
    if (
        hashes["adapter_manifest_sha256"] != authority["adapter_manifest_sha256"]
        or hashes["classification_sha256"] != authority["classification_sha256"]
    ):
        raise ValueError("MegaVul exact canonical input mismatch")
    signature_inputs = {**upstream, "canonical": hashes}
    signatures.verify_signature_artifact(
        signature_dir, artifact=common.SIGNATURE_ARTIFACT,
        inputs=signature_inputs, closed_count=len(closed),
    )
    sig_summary = json.loads((signature_dir / "summary.json").read_text())
    exact_inputs = {
        "effective": upstream["effective"],
        "resource_policy": upstream["resource_policy"],
        "hard_equivalence": upstream["relations"]["hard_equivalence"],
        "family_g1": upstream["relations"]["family"],
        "signature_audit": {
            "artifact": common.SIGNATURE_ARTIFACT,
            "signature_policy": sig_summary["signature_policy"],
            "inputs": signature_inputs,
            "sample_signatures_sha256": sha256_file(
                signature_dir / "sample_signatures.jsonl"
            ),
            "lsh_candidate_census_sha256": sha256_file(
                signature_dir / "lsh_candidate_census.jsonl"
            ),
        },
        "canonical": hashes,
    }
    closed_count = sig_summary["scope"]["closed_world_qualified_samples"]
    if (
        closed_count != len(closed)
        or closed_count != json.loads(
            (family_dir / "summary.json").read_text()
        )["scope"]["closed_world_qualified_samples"]
    ):
        raise ValueError("MegaVul exact G1 closed-world mismatch")
    core.verify_exact_artifact(
        output_dir, artifact=ARTIFACT, inputs=exact_inputs,
        closed_count=closed_count,
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    for name in (
        "effective-dir", "audit-dir", "resource-policy-dir",
        "hard-equivalence-dir", "family-dir", "signature-dir",
        "canonical-root", "output-dir",
    ):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument(
        "--max-bucket-pairs", type=int,
        default=DEFAULT_MAX_BUCKET_PAIR_OCCURRENCES,
    )
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    kwargs = {
        name.replace("-", "_"): getattr(args, name.replace("-", "_"))
        for name in (
            "effective-dir", "audit-dir", "resource-policy-dir",
            "hard-equivalence-dir", "family-dir", "signature-dir",
            "canonical-root", "output-dir",
        )
    }
    if args.check_existing:
        verify_existing(**kwargs)
    else:
        build(
            **kwargs, workers=args.workers,
            max_bucket_pairs=args.max_bucket_pairs,
        )


if __name__ == "__main__":
    main()
