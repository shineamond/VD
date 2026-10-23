from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.dedup import near_clone_relations_core as core

ARTIFACT = {"name": "diversevul_near_clone_relations", "version": 4}
RELATION_SCHEMA = core.RELATION_SCHEMA
_REQUIRED_EXACT_AUDIT = {"name": "diversevul_near_clone_exact_audit", "version": 5}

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
    "threshold_origin": "pre_registered_transfer_from_primevul_v1",
    "diversevul_boundary_review_status": "completed",
}


def _manual_review_specs() -> list[dict[str, str]]:
    # Representative source-reviewed pairs, not a claim that the entire queue was reviewed.
    return [
        {
            "a": "diversevul_293066",
            "b": "diversevul_49551",
            "side": "accepted",
            "review": "FRR/Quagga attr_show_all is a copied implementation across repositories",
        },
        {
            "a": "diversevul_155902",
            "b": "diversevul_156015",
            "side": "accepted",
            "review": "MongoDB releaseUser body is preserved across the manager-class rename",
        },
        {
            "a": "diversevul_172576",
            "b": "diversevul_321027",
            "side": "accepted",
            "review": "http_parser_parse_url is copied into Node with a cast change",
        },
        {
            "a": "diversevul_10778",
            "b": "diversevul_10780",
            "side": "accepted",
            "review": "OpenJPEG LRCP/RLCP copied sibling iterators differ in loop order; soft-family only",
        },
        {
            "a": "diversevul_76945",
            "b": "diversevul_85457",
            "side": "rejected_boundary",
            "review": "tcp_shift_skb_data revisions differ by an additional safety check; lineage false negative",
        },
        {
            "a": "diversevul_15720",
            "b": "diversevul_57593",
            "side": "rejected_boundary",
            "review": "attach_recursive_mnt revisions differ in umount_tree flags; lineage false negative",
        },
        {
            "a": "diversevul_135293",
            "b": "diversevul_151178",
            "side": "rejected_boundary",
            "review": "Exiv2 PSD/WebP writeMetadata methods share a generic wrapper but serve distinct formats",
        },
        {
            "a": "diversevul_204556",
            "b": "diversevul_204561",
            "side": "rejected_boundary",
            "review": "OpenEXR attribute writeValueTo wrappers operate on different attribute types",
        },
    ]


def _selection_basis(
    census: dict[str, Any],
    edges: list[dict[str, Any]],
    reviewed: list[dict[str, Any]],
    queue: list[dict[str, Any]],
) -> dict[str, Any]:
    bridging = [r["shared_shingles"] for r in edges if not r["same_g1_family"]]
    return {
        "threshold_origin": FROZEN_POLICY["threshold_origin"],
        "threshold_selected_using_diversevul_labels": False,
        "threshold_selected_using_diversevul_splits": False,
        "downstream_accuracy_used": False,
        "diversevul_boundary_review_status": FROZEN_POLICY[
            "diversevul_boundary_review_status"
        ],
        "boundary_review_queue_rows": len(queue),
        "corpus_geometry": {
            "g1_bridging_edges": census["g1_bridging_near_clone_edges"],
            "cross_repository_edges": census["cross_repository_near_clone_edges"],
            "max_component_size": census["max_component_size"],
            "min_shared_shingles_among_g1_bridges": min(bridging, default=None),
        },
        "manual_boundary_review": {
            "examples_reviewed": len(reviewed),
            "finding": (
                "0.95 retains copied implementations and sibling functions; "
                "nearby rejected pairs include both generic wrappers and "
                "same-function revisions with security-relevant changes"
            ),
            "limitation": (
                "Jaccard is not a semantic-identity test; near-clone relations "
                "are soft leakage groups, never hard aliases or deletions"
            ),
            "minimum_shared_shingle_gate_added": False,
            "reason_no_extra_minimum": (
                "the reviewed FRR/Quagga copied implementation has only 26 "
                "shared shingles, while semantic-distinct siblings can have "
                "far more; a count gate would not resolve this ambiguity"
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
        with_review_queue=True,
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
        extra_scope={"threshold_transferred_and_pinned": True},
        with_review_queue=True,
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
