"""Merge frozen MegaVul G1 and soft near clones into post-cap final families G2."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

if __package__ in (None, ""):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.dedup import (
    final_function_families_core as core,
)
from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact

ARTIFACT = {"name": "megavul_final_function_family_relations", "version": 1}
_REQUIRED_G1 = {"name": "megavul_function_family_relations", "version": 1}
_REQUIRED_NEAR = {"name": "megavul_near_clone_relations", "version": 1}
FAMILY_SCHEMA = {"name": "megavul_final_function_family", "version": 1}
NAMESPACE = "megavul_final_function_family_v1"


def _require_soft_candidate_contract(g1: dict, near: dict) -> None:
    """Do not promote candidate/near-clone links to pair or training authority."""
    candidate = g1.get("candidate_pairs", {})
    scope = near.get("scope", {})
    if (
        candidate.get("verification_status") != "candidate_only"
        or candidate.get("family_link_only") is not True
        or candidate.get("training_authorized") is not False
        or candidate.get("ranking_authorized") is not False
        or scope.get("candidate_before_after_pairs_remain_unverified") is not True
        or scope.get("collapse_or_alias_semantics") is not False
        or scope.get("near_clone_relations_frozen") is not True
        or scope.get("training_authorized") is not False
        or scope.get("ranking_authorized") is not False
    ):
        raise ValueError("MegaVul G2 input attempts to promote soft relations")


def build(*, g1_dir: Path, near_clone_dir: Path, output_dir: Path) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)
    # Shared G2 validates completed inputs before publishing. This lightweight
    # preflight also enforces MegaVul-specific candidate-only semantics.
    g1 = json.loads((g1_dir / "summary.json").read_text())
    near = json.loads((near_clone_dir / "summary.json").read_text())
    _require_soft_candidate_contract(g1, near)
    core.build_final_families(
        g1_dir=g1_dir,
        near_clone_dir=near_clone_dir,
        output_dir=output_dir,
        artifact=ARTIFACT,
        g1_artifact=_REQUIRED_G1,
        near_artifact=_REQUIRED_NEAR,
        family_schema=FAMILY_SCHEMA,
        component_namespace=NAMESPACE,
        producer_path=Path(__file__),
    )


def verify_existing(
    *, g1_dir: Path, near_clone_dir: Path, output_dir: Path,
) -> None:
    """Validate immutable G2 integrity and input identity without rebuilding."""
    g1, g1_identity = validate_completed_artifact(g1_dir, _REQUIRED_G1)
    near, near_identity = validate_completed_artifact(
        near_clone_dir, _REQUIRED_NEAR
    )
    g2, _ = validate_completed_artifact(output_dir, ARTIFACT)
    _require_soft_candidate_contract(g1, near)

    g1_sha = g1["outputs"]["family_components_pre_near_clone.jsonl"]["sha256"]
    near_sha = near["outputs"]["near_clone_edges.jsonl"]["sha256"]
    g1_scope = g1.get("scope", {})
    upstream = near.get("inputs", {}).get("upstream_g1", {})
    if (
        g1_scope.get("family_stage") != "provenance_and_patch_pre_near_clone"
        or g1_scope.get("common_resource_cap_applied") is not True
        or g1_scope.get("near_clone", {}).get("active") is not False
        or near.get("scope", {}).get("threshold_selected") is not True
        or upstream.get("artifact") != _REQUIRED_G1
        or upstream.get("relation_schema") != g1.get("relation_schema")
        or upstream.get("inputs") != g1.get("inputs")
        or upstream.get("components_sha256") != g1_sha
        or near.get("inputs", {}).get("closed_world_qualified_samples")
        != g1_scope.get("closed_world_qualified_samples")
    ):
        raise ValueError("MegaVul frozen G1/near-clone semantics mismatch")

    expected_inputs = {
        "g1": {**g1_identity, "family_components_sha256": g1_sha},
        "near_clone": {**near_identity, "near_clone_edges_sha256": near_sha},
    }
    census = g2.get("final_family_census", {})
    near_census = near.get("threshold_component_census", {})
    scope = g2.get("scope", {})
    outputs = g2.get("outputs", {})
    # Census is checked against the frozen exact audit at build time. The
    # checker only checks its recorded values, not the expensive union again.
    census_keys = (
        "components", "multi_sample_components",
        "samples_in_multi_sample_components", "max_component_size",
        "cross_split_components", "samples_in_cross_split_components",
        "mixed_label_components", "samples_in_mixed_label_components",
        "component_size_distribution",
    )
    if (
        g2.get("inputs") != expected_inputs
        or g2.get("family_schema") != FAMILY_SCHEMA
        or g2.get("relation_sources") != [
            "pre_near_clone_G1_components",
            "frozen_near_clone_token_shingle/v1",
        ]
        or g2.get("near_clone_policy") != near.get("frozen_policy")
        or g2.get("near_clone_edges") != near["counts"]["near_clone_edges"]
        or g2.get("near_clone_g1_bridging_edges")
        != near["counts"]["g1_bridging_edges"]
        or any(census.get(key) != near_census.get(key) for key in census_keys)
        or census.get("singleton_components")
        != census.get("component_size_distribution", {}).get("1", 0)
        or scope != {
            "closed_world_qualified_samples":
                g1_scope["closed_world_qualified_samples"],
            "relation_construction_label_blind": True,
            "labels_and_split_metadata_read_after_components": True,
            "near_clone_applied": True,
            "soft_family_members_never_collapsed_or_aliased": True,
            "split_assignment_frozen": False,
        }
        or set(outputs) != set(core.OUTPUT_FILES)
        or outputs["family_components.jsonl"]["rows"]
        != census.get("components")
        or outputs["sample_family_membership.jsonl"]["rows"]
        != scope["closed_world_qualified_samples"]
        or outputs["cross_split_components.jsonl"]["rows"]
        != census.get("cross_split_components")
    ):
        raise ValueError("MegaVul G2 frozen contract/inputs mismatch")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--g1-dir", type=Path, required=True)
    parser.add_argument("--near-clone-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    paths = {
        "g1_dir": args.g1_dir,
        "near_clone_dir": args.near_clone_dir,
        "output_dir": args.output_dir,
    }
    if args.check_existing:
        verify_existing(**paths)
    else:
        build(**paths)


if __name__ == "__main__":
    main()
