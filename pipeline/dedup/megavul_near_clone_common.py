"""MegaVul near-clone input adapter for immutable fixed-cap v2 and candidate G1."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pipeline.artifact_io import iter_jsonl, sha256_file
from pipeline.dedup import (
    build_megavul_function_families as mega_g1,
    build_megavul_hard_equivalence as mega_hard,
    family_components_core as families,
    hard_equivalence_core as hard,
    near_clone_signatures_core as signatures,
)

CAP_ARTIFACT = {"name": "megavul_common_resource_policy", "version": 2}
HARD_ARTIFACT = mega_hard.ARTIFACT
G1_ARTIFACT = mega_g1.ARTIFACT
SIGNATURE_ARTIFACT = {"name": "megavul_near_clone_signature_audit", "version": 1}
EXACT_ARTIFACT = {"name": "megavul_near_clone_exact_audit", "version": 1}
SHINGLE_PERSON = b"MVNCLONEv1"


def canonical_paths(root: Path) -> tuple[list[Path], dict[str, str]]:
    _, paths, hashes = mega_hard._canonical_inputs(root)
    return paths, {
        "adapter_manifest_sha256": hashes["adapter_manifest"],
        "classification_sha256": hashes["canonical"],
        "canonical_complete_sha256": hashes["canonical_complete"],
        "pair_candidates_sha256": hashes["pair_candidates"],
    }


def load_inputs(
    *, effective_dir: Path, resource_policy_dir: Path, hard_dir: Path,
    family_dir: Path, expected_cap: dict[str, Any],
    expected_hard: dict[str, Any], expected_family: dict[str, Any],
    audit_dir: Path, canonical_root: Path,
) -> tuple[set[str], dict[str, set[tuple[str, str]]],
           dict[str, Any], dict[str, dict[str, Any]], dict[str, str]]:
    if (
        expected_cap != CAP_ARTIFACT
        or expected_hard != HARD_ARTIFACT
        or expected_family != G1_ARTIFACT
    ):
        raise ValueError("MegaVul near-clone upstream artifact identity mismatch")

    prepared, family_inputs = mega_g1._prepare(
        effective_dir=effective_dir, audit_dir=audit_dir,
        resource_policy_dir=resource_policy_dir,
        hard_equivalence_dir=hard_dir, canonical_root=canonical_root,
    )
    g1_summary = families.verify_g1_artifact(
        family_dir, artifact=G1_ARTIFACT,
        relation_schema=mega_g1.RELATION_SCHEMA,
        expected_inputs=family_inputs,
    )
    closed_ids = set(prepared.samples)
    mega_g1._validate_pair_payloads(
        output_dir=family_dir, hard_equivalence_dir=hard_dir,
        retained_ids=closed_ids, summary=g1_summary,
    )
    if (
        not closed_ids
        or g1_summary["scope"].get("relation_construction_label_blind") is not True
        or g1_summary.get("candidate_pairs", {}).get("verification_status")
        != "candidate_only"
    ):
        raise ValueError("MegaVul G1 closed-world/candidate contract mismatch")
    # Validate the partition, not just the output checksum and sample count.
    seen: set[str] = set()
    for component in iter_jsonl(
        family_dir / "family_components_pre_near_clone.jsonl"
    ):
        members = component.get("member_ids")
        if (
            not isinstance(members, list) or not members
            or members != sorted(set(members))
            or not set(members) <= closed_ids
            or seen.intersection(members)
        ):
            raise ValueError("MegaVul G1 family partition mismatch")
        seen.update(members)
    if seen != closed_ids:
        raise ValueError("MegaVul G1 family coverage mismatch")

    _, qualified, effective_hashes = hard._validate_effective_artifact(effective_dir)
    if set(qualified) != closed_ids.union(
        row["sample_id"] for row in iter_jsonl(
            resource_policy_dir / "cap_exclusions.jsonl"
        )
    ):
        raise ValueError("MegaVul near-clone effective/cap partition mismatch")
    references = signatures._load_reference_pairs(
        hard_dir=hard_dir, family_dir=family_dir, closed_ids=closed_ids
    )
    # G1's filenames remain shared, but the evidence is candidate-only.
    references["candidate_before_after_pair"] = references.pop(
        "official_pair_edges"
    )
    hard_identity = {
        **prepared.hard_identity,
        "reference_sha256": sha256_file(
            hard_dir / "hard_equivalence_duplicate_components.jsonl"
        ),
    }
    inputs = {
        "effective": {
            key: effective_hashes[key]
            for key in (
                "sample_results_sha256", "graph_quality_sha256", "summary_sha256"
            )
        },
        "resource_policy": prepared.resource_identity,
        "relations": {
            "hard_equivalence": hard_identity,
            "family": {
                "artifact": G1_ARTIFACT,
                "relation_schema": mega_g1.RELATION_SCHEMA,
                "inputs": family_inputs,
                "components_sha256": sha256_file(
                    family_dir / "family_components_pre_near_clone.jsonl"
                ),
                "provenance_edges_sha256": sha256_file(
                    family_dir / "provenance_edges.jsonl"
                ),
                "candidate_pair_edges_sha256": sha256_file(
                    family_dir / "official_pair_edges.jsonl"
                ),
            },
        },
    }
    canonical_authority = {
        "adapter_manifest_sha256":
            family_inputs["canonical"]["adapter_manifest_sha256"],
        "classification_sha256":
            family_inputs["canonical"]["canonical_sha256"],
    }
    return closed_ids, references, inputs, qualified, canonical_authority
