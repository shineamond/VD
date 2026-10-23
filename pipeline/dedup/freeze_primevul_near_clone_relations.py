from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.dedup import near_clone_relations_core as core

ARTIFACT = {"name": "primevul_near_clone_relations", "version": 2}
RELATION_SCHEMA = core.RELATION_SCHEMA
_REQUIRED_EXACT_AUDIT = {"name": "primevul_near_clone_exact_audit", "version": 3}

FROZEN_POLICY = {
    "normalization_policy": {
        "name": "conservative_source_token_normalization",
        "version": 1,
    },
    "shingle_size": 7,
    "candidate_policy": {
        "name": "token_shingle_kmv_candidate_generation",
        "version": 1,
        "kmv_sketch_size": 16,
        "candidate_shared_sketch_hashes_min": 1,
        "candidate_min_possible_jaccard": 0.70,
    },
    "exact_similarity": "set_jaccard_over_unique_7_token_shingles",
    "threshold": 0.95,
    "minimum_shared_shingles": None,
}


def _manual_review_specs() -> list[dict[str, Any]]:
    return [
        {
            "a": "primevul_1000",
            "b": "primevul_159100",
            "side": "accepted",
            "review": "same function after repository-path move; added memset only",
        },
        {
            "a": "primevul_343160",
            "b": "primevul_343165",
            "side": "accepted",
            "review": "IPv6/IPv4 copied sibling implementation; one format-specifier change",
        },
        {
            "a": "primevul_350542",
            "b": "primevul_42213",
            "side": "accepted",
            "review": "same Linux free_vpid function across mirror/file move; only static qualifier differs",
        },
        {
            "a": "primevul_256936",
            "b": "primevul_381901",
            "side": "rejected_boundary",
            "review": "different image-format writeMetadata wrappers with template-identical body",
        },
        {
            "a": "primevul_302588",
            "b": "primevul_302757",
            "side": "rejected_boundary",
            "review": "different color-space getDeviceN methods with generic wrapper body",
        },
        {
            "a": "primevul_457084",
            "b": "primevul_457085",
            "side": "rejected_boundary",
            "review": "DecipherImage and EncipherImage sibling wrappers; semantics differ despite near-identical shell",
        },
    ]


def _selection_basis(
    census: dict[str, Any],
    edges: list[dict[str, Any]],
    reviewed: list[dict[str, Any]],
    queue: list[dict[str, Any]],
) -> dict[str, Any]:
    bridging = [r["shared_shingles"] for r in edges if not r["same_g1_family"]]
    minimum = min(bridging, default=None)
    return {
        "downstream_accuracy_used": False,
        "labels_used_to_select_threshold": False,
        "official_split_used_to_select_threshold": False,
        "corpus_geometry": {
            "max_component_size_unchanged_across_grid": 51,
            "no_components_gt_100_across_grid": True,
            "threshold_0_95_g1_bridging_edges": census[
                "g1_bridging_near_clone_edges"
            ],
            "threshold_0_95_cross_repository_edges": census[
                "cross_repository_near_clone_edges"
            ],
            "threshold_0_95_min_shared_shingles_among_g1_bridges": minimum,
        },
        "manual_boundary_review": {
            "finding": (
                "accepted side at/above 0.95 showed file moves, mirrors, ports, "
                "or copied sibling implementations; immediately below 0.95 "
                "generic sibling/template wrappers begin to appear"
            ),
            "minimum_shared_shingle_gate_added": False,
            "reason_no_extra_minimum": (
                f"all {census['g1_bridging_near_clone_edges']} G1-bridging "
                f"edges at >=0.95 had at least {minimum} "
                "shared 7-token shingles; audited low-evidence bridges were "
                "genuine mirror/file-move/copy lineage examples"
            ),
        },
    }


def build(*, exact_audit_dir: Path, output_dir: Path) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    _, inputs, edges, reviewed, queue, census = core.prepare_frozen_relations(
        exact_audit_dir,
        exact_artifact=_REQUIRED_EXACT_AUDIT,
        frozen_policy=FROZEN_POLICY,
        review_specs=_manual_review_specs(),
        with_review_queue=False,
    )
    core.publish_frozen_relations(
        output_dir=output_dir,
        artifact=ARTIFACT,
        producer_path=Path(__file__),
        frozen_policy=FROZEN_POLICY,
        inputs=inputs,
        edges=edges,
        reviewed=reviewed,
        review_queue=queue,
        census=census,
        selection_basis=_selection_basis(census, edges, reviewed, queue),
        extra_scope={},
        with_review_queue=False,
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--exact-audit-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(
        exact_audit_dir=args.exact_audit_dir.resolve(),
        output_dir=args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
